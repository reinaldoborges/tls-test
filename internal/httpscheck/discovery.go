package httpscheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math"
	"net"
	"strings"
	"time"
)

const (
	// DiscoveryMaxAttempts is the largest number of handshake combinations to test.
	DiscoveryMaxAttempts = 32
	// DiscoveryMaxDuration is the longest duration allowed for a discovery run.
	DiscoveryMaxDuration = 30 * time.Second
	// DiscoveryAttemptTimeout is the timeout for an individual handshake.
	DiscoveryAttemptTimeout = 5 * time.Second
)

// DiscoveryOutcome classifies the result of a discovery handshake.
type DiscoveryOutcome string

const (
	// DiscoveryAccepted indicates that the requested parameters were negotiated.
	DiscoveryAccepted DiscoveryOutcome = "accepted"
	// DiscoveryRejected indicates that the peer explicitly rejected the request.
	DiscoveryRejected DiscoveryOutcome = "rejected"
	// DiscoveryInconclusive indicates that the result did not establish support or rejection.
	DiscoveryInconclusive DiscoveryOutcome = "inconclusive"
	// DiscoveryLocalLimit indicates that local policy or capability prevented the attempt.
	DiscoveryLocalLimit DiscoveryOutcome = "local limitation"
	// DiscoveryInapplicable identifies a combination that cannot apply.
	DiscoveryInapplicable DiscoveryOutcome = "inapplicable"
	// DiscoveryMismatch indicates that observed parameters differ from the request.
	DiscoveryMismatch DiscoveryOutcome = "actual-parameter mismatch"
	// DiscoveryUnattempted identifies work left unfinished when discovery stops.
	DiscoveryUnattempted DiscoveryOutcome = "unattempted"
)

// DiscoveryConfig tests selected versions against the selected suite
// categories and groups. Nil suite or group selections use backend defaults.
type DiscoveryConfig struct {
	Config   Config
	Versions []uint16
	// DefaultVersions performs a default version offer in each combination,
	// rather than enumerating individual versions.
	DefaultVersions bool
	MaxAttempts     int
	MaxDuration     time.Duration
	Progress        func(DiscoveryProgress) `json:"-"`
}

// DiscoveryProgress describes completed work at a point in a running discovery.
type DiscoveryProgress struct {
	Attempted int
	Completed int
	Planned   int
	Elapsed   time.Duration
}

// DiscoveryObservation records one attempted or locally inapplicable TLS
// parameter combination.
type DiscoveryObservation struct {
	Version          uint16
	CipherSuite      uint16
	TLS13CipherSuite uint16
	Group            tls.CurveID
	SignatureScheme  uint16
	Actual           TLSResult
	Verification     VerificationResult
	FailureStage     Stage
	Outcome          DiscoveryOutcome
	Detail           string
}

// DiscoveryResult contains the observations and limits for a discovery run.
type DiscoveryResult struct {
	Backend                 Backend
	Observations            []DiscoveryObservation
	Stopped                 string
	Warnings                []string
	MaxAttempts             int
	MaxDuration             time.Duration
	DisableHybrid           bool
	Attempted               int
	Planned                 int
	PlannedKnown            bool
	Unattempted             int
	Elapsed                 time.Duration
	UnattemptedCombinations []DiscoveryObservation
	UnattemptedTruncated    bool
	OutcomeCounts           map[DiscoveryOutcome]int
}

// Discover performs only direct, fresh TLS handshakes, never HTTP requests.
func (s *Service) Discover(ctx context.Context, config DiscoveryConfig) (result DiscoveryResult) {
	started := time.Now()
	defer func() {
		result.Elapsed = time.Since(started)
		result.Unattempted = max(0, result.Planned-len(result.Observations))
		result.OutcomeCounts = make(map[DiscoveryOutcome]int)
		for _, observation := range result.Observations {
			result.OutcomeCounts[observation.Outcome]++
		}
	}()
	result = DiscoveryResult{Backend: SelectedBackend(config.Config.Backend), MaxAttempts: config.MaxAttempts, MaxDuration: config.MaxDuration, DisableHybrid: config.Config.TLS.DisableHybrid}
	if err := ValidateBackend(config.Config.Backend); err != nil {
		result.Stopped = err.Error()
		return result
	}
	if result.Backend == BackendOpenSSL {
		return s.discoverOpenSSL(ctx, config)
	}
	if result.MaxAttempts == 0 {
		result.MaxAttempts = DiscoveryMaxAttempts
	}
	if result.MaxDuration == 0 {
		result.MaxDuration = DiscoveryMaxDuration
	}
	if result.MaxAttempts < 1 || result.MaxAttempts > DiscoveryMaxAttempts || result.MaxDuration <= 0 || result.MaxDuration > DiscoveryMaxDuration {
		result.Stopped = "invalid discovery limits"
		return result
	}
	target, err := validateURL(config.Config.URL)
	if err != nil {
		result.Stopped = err.Error()
		return result
	}
	minVersion, maxVersion, warnings, err := config.Config.TLS.versionBounds()
	if err != nil {
		result.Stopped = err.Error()
		return result
	}
	result.Warnings = warnings
	if config.Config.TLS.SignatureSchemes != nil && len(config.Config.TLS.SignatureSchemes) == 0 && maxVersion >= tls.VersionTLS12 {
		result.Stopped = "select at least one TLS signature scheme"
		return result
	}
	if config.Config.SkipVerification {
		result.Warnings = append(result.Warnings, "WARNING: certificate and hostname verification are disabled; observations are unverified.")
	}
	roots, err := makeRootPool(config.Config)
	if err != nil {
		result.Stopped = "local trust error: " + err.Error()
		return result
	}
	if config.DefaultVersions && (len(config.Versions) != 0 || config.Config.TLS.Versions != nil ||
		config.Config.TLS.MinVersion != 0 || config.Config.TLS.MaxVersion != 0) {
		result.Stopped = "default TLS versions cannot be combined with an explicit version selection or range"
		return result
	}
	if len(config.Versions) == 0 && !config.DefaultVersions {
		result.Stopped = "select at least one TLS version"
		return result
	}
	selected := make(map[uint16]bool, len(config.Config.TLS.Versions))
	for _, v := range config.Config.TLS.Versions {
		selected[v] = true
	}
	seen := make(map[uint16]bool, len(config.Versions))
	for _, v := range config.Versions {
		if v < minVersion || v > maxVersion || v < tls.VersionTLS10 || v > tls.VersionTLS13 {
			result.Stopped = "selected version is outside the configured TLS range"
			return result
		}
		if config.Config.TLS.Versions != nil && seen[v] {
			result.Stopped = "duplicate selected TLS version"
			return result
		}
		seen[v] = true
		if config.Config.TLS.Versions != nil && !selected[v] {
			result.Stopped = "selected version is outside the configured TLS selection"
			return result
		}
	}
	if config.Config.TLS.Versions != nil && len(seen) != len(selected) {
		result.Stopped = "discovery versions do not include the entire configured TLS selection"
		return result
	}
	olderActive := config.DefaultVersions && minVersion < tls.VersionTLS13
	for _, version := range config.Versions {
		olderActive = olderActive || version < tls.VersionTLS13
	}
	if olderActive && config.Config.TLS.CipherSuites != nil && len(config.Config.TLS.CipherSuites) == 0 {
		result.Stopped = "empty cipher suite selection is invalid for discovery"
		return result
	}
	if olderActive && config.Config.TLS.CipherSuites != nil {
		validationOptions := config.Config.TLS
		validationOptions.Versions = nil
		cipherWarnings, err := validationOptions.validateCiphers(tls.VersionTLS10, tls.VersionTLS13)
		if err != nil {
			result.Stopped = err.Error()
			return result
		}
		for _, warning := range cipherWarnings {
			if !containsWarning(result.Warnings, warning) {
				result.Warnings = append(result.Warnings, warning)
			}
		}
	}
	if config.Config.TLS.Groups != nil && len(config.Config.TLS.Groups) == 0 {
		result.Stopped = "empty group selection is invalid for discovery"
		return result
	}
	suites := config.Config.TLS.CipherSuites
	if suites == nil || len(suites) == 0 {
		suites = []uint16{0}
	}
	tls13Suites := config.Config.TLS.TLS13CipherSuites
	if tls13Suites == nil || len(tls13Suites) == 0 {
		tls13Suites = []uint16{0}
	}
	groups := config.Config.TLS.Groups
	if groups == nil {
		groups = []tls.CurveID{0}
	}
	signatures := config.Config.TLS.SignatureSchemes
	if len(signatures) == 0 {
		signatures = []uint16{0}
	}
	ctx, cancel := context.WithDeadline(ctx, started.Add(result.MaxDuration))
	defer cancel()
	port := target.Port()
	if port == "" {
		port = "443"
	}
	address := net.JoinHostPort(target.Hostname(), port)
	versions := config.Versions
	if config.DefaultVersions {
		versions = []uint16{0}
	}
	planned, total := discoveryPlan(versions, suites, tls13Suites, groups, signatures,
		config.Config.TLS.CipherSuites != nil, config.Config.TLS.TLS13CipherSuites != nil,
		len(config.Config.TLS.SignatureSchemes) > 0)
	defer func() {
		if len(result.Observations) < len(planned) {
			result.UnattemptedCombinations = append([]DiscoveryObservation(nil), planned[len(result.Observations):]...)
			for i := range result.UnattemptedCombinations {
				result.UnattemptedCombinations[i].Actual = initialTLSResult(result.Backend)
			}
		}
		result.UnattemptedTruncated = result.Planned-len(result.Observations) > len(result.UnattemptedCombinations)
	}()
	result.Planned = total
	result.PlannedKnown = true
	publish := func() {
		if config.Progress != nil {
			config.Progress(DiscoveryProgress{
				Attempted: result.Attempted, Completed: len(result.Observations),
				Planned: result.Planned, Elapsed: time.Since(started),
			})
		}
	}
	for _, version := range versions {
		signatureCandidates := signatures
		if version != 0 && version < tls.VersionTLS12 {
			signatureCandidates = []uint16{0}
		}
		legacyCandidates, tls13Candidates := suites, tls13Suites
		switch version {
		case tls.VersionTLS13:
			legacyCandidates = []uint16{0}
		case tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12:
			tls13Candidates = []uint16{0}
		}
		for _, legacySuite := range legacyCandidates {
			for _, tls13Suite := range tls13Candidates {
				for _, group := range groups {
					for _, signature := range signatureCandidates {
						if err := ctx.Err(); err != nil {
							result.Stopped = err.Error()
							return result
						}
						observation := DiscoveryObservation{
							Version: version, CipherSuite: legacySuite,
							TLS13CipherSuite: tls13Suite, Group: group, SignatureScheme: signature,
							Actual: initialTLSResult(result.Backend),
						}
						if detail := inapplicableCombination(observation); detail != "" {
							observation.Outcome, observation.Detail = DiscoveryInapplicable, detail
							result.Observations = append(result.Observations, observation)
							publish()
							continue
						}
						options := config.Config.TLS
						if version != 0 {
							options.MinVersion, options.MaxVersion = 0, 0
							options.Versions = []uint16{version}
						}
						if version == tls.VersionTLS13 {
							options.CipherSuites = nil
						}
						if legacySuite != 0 {
							options.CipherSuites = []uint16{legacySuite}
						}
						if tls13Suite != 0 {
							options.TLS13CipherSuites = []uint16{tls13Suite}
						}
						if group != 0 {
							options.Groups = []tls.CurveID{group}
						}
						if signature != 0 {
							options.SignatureSchemes = []uint16{signature}
						}
						min, max, _, err := options.versionRange()
						if err == nil {
							err = options.validateSignatureSchemes(max)
						}
						if err == nil {
							var cipherWarnings []string
							cipherWarnings, err = options.validateCiphers(min, max)
							for _, warning := range cipherWarnings {
								if !containsWarning(result.Warnings, warning) {
									result.Warnings = append(result.Warnings, warning)
								}
							}
						}
						if err == nil {
							activeVersions := []uint16{version}
							if version == 0 {
								activeVersions = make([]uint16, 0, int(max-min)+1)
								for active := min; active <= max; active++ {
									activeVersions = append(activeVersions, active)
								}
							}
							err = options.ValidateTLS13CipherSuites(config.Config.Backend, activeVersions)
						}
						var curves []tls.CurveID
						var ciphers []uint16
						if err == nil {
							curves, ciphers, err = options.keyExchangeSettings(max)
						}
						if err != nil {
							observation.Outcome, observation.Detail = DiscoveryLocalLimit, err.Error()
							observation.FailureStage = StageInput
						} else {
							if result.Attempted >= result.MaxAttempts {
								result.Stopped = "attempt limit reached; remaining combinations were not tested"
								return result
							}
							attemptCtx, attemptCancel := context.WithTimeout(ctx, DiscoveryAttemptTimeout)
							var attempted bool
							observation, attempted = discoverHandshake(attemptCtx, address, target.Hostname(), roots, config.Config.SkipVerification, curves, ciphers, min, max, observation)
							if attempted {
								result.Attempted++
							}
							attemptCancel()
						}
						result.Observations = append(result.Observations, observation)
						publish()
						if err := ctx.Err(); err != nil {
							result.Stopped = err.Error()
							return result
						}
					}
				}
			}
		}
		if version == tls.VersionTLS13 && config.Config.TLS.CipherSuites != nil {
			for _, legacySuite := range suites {
				for _, group := range groups {
					for _, signature := range signatureCandidates {
						observation := DiscoveryObservation{
							Version: version, CipherSuite: legacySuite, Group: group, SignatureScheme: signature,
						}
						if !recordLocalLimit(ctx, &result, observation,
							"TLS 1.0–1.2 cipher suite is not applicable to TLS 1.3") {
							return result
						}
						publish()
					}
				}
			}
		} else if version != 0 && version != tls.VersionTLS13 &&
			config.Config.TLS.TLS13CipherSuites != nil {
			for _, tls13Suite := range tls13Suites {
				for _, group := range groups {
					for _, signature := range signatureCandidates {
						observation := DiscoveryObservation{
							Version: version, TLS13CipherSuite: tls13Suite, Group: group, SignatureScheme: signature,
						}
						if !recordLocalLimit(ctx, &result, observation,
							"TLS 1.3 cipher suite is not applicable to the selected TLS version") {
							return result
						}
						publish()
					}
				}
			}
		}
		if version != 0 && version < tls.VersionTLS12 && len(config.Config.TLS.SignatureSchemes) > 0 {
			for _, suite := range suites {
				for _, group := range groups {
					for _, signature := range signatures {
						observation := DiscoveryObservation{
							Version: version, CipherSuite: suite, Group: group, SignatureScheme: signature,
						}
						if !recordLocalLimit(ctx, &result, observation,
							"TLS signature scheme selection is not applicable before TLS 1.2") {
							return result
						}
						publish()
					}
				}
			}
		}
	}
	return result
}

func inapplicableCombination(observation DiscoveryObservation) string {
	if observation.Group != 0 && observation.CipherSuite != 0 && isRSASuite(observation.CipherSuite) {
		return "RSA key exchange does not negotiate a group"
	}
	if observation.Version != 0 && observation.Version < tls.VersionTLS13 && observation.Group != 0 {
		if group, ok := groupInfo(observation.Group); ok && group.class != "classical" {
			return "the selected group requires TLS 1.3"
		}
	}
	if observation.Version != 0 && observation.CipherSuite != 0 {
		for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			if suite.ID != observation.CipherSuite {
				continue
			}
			for _, version := range suite.SupportedVersions {
				if version == observation.Version {
					return ""
				}
			}
			return "the selected cipher suite is not applicable to this TLS version"
		}
	}
	return ""
}

func discoveryPlan(versions, suites, tls13Suites []uint16, groups []tls.CurveID, signatures []uint16, explicitLegacy, explicitTLS13, explicitSignatures bool) ([]DiscoveryObservation, int) {
	const maxRetained = 65536
	var plan []DiscoveryObservation
	add := func(version, suite, tls13Suite uint16, signatureCandidates []uint16) {
		for _, group := range groups {
			for _, signature := range signatureCandidates {
				if len(plan) == maxRetained {
					return
				}
				plan = append(plan, DiscoveryObservation{
					Version: version, CipherSuite: suite, TLS13CipherSuite: tls13Suite,
					Group: group, SignatureScheme: signature, Outcome: DiscoveryUnattempted,
				})
			}
		}
	}
	total := 0
	for _, version := range versions {
		signatureCandidates := signatures
		if version != 0 && version < tls.VersionTLS12 {
			signatureCandidates = []uint16{0}
		}
		legacyCandidates, tls13Candidates := suites, tls13Suites
		if version == tls.VersionTLS13 {
			legacyCandidates = []uint16{0}
		} else if version != 0 {
			tls13Candidates = []uint16{0}
		}
		suiteCount := len(legacyCandidates) * len(tls13Candidates)
		if version == tls.VersionTLS13 && explicitLegacy {
			suiteCount += len(suites)
		} else if version != 0 && version != tls.VersionTLS13 && explicitTLS13 {
			suiteCount += len(tls13Suites)
		}
		count := suiteCount
		for _, factor := range []int{len(groups), len(signatureCandidates)} {
			if factor != 0 && count > math.MaxInt/factor {
				count = math.MaxInt
				break
			}
			count *= factor
		}
		if total > math.MaxInt-count {
			total = math.MaxInt
		} else {
			total += count
		}
		if version != 0 && version < tls.VersionTLS12 && explicitSignatures {
			extra := len(suites)
			for _, factor := range []int{len(groups), len(signatures)} {
				if factor != 0 && extra > math.MaxInt/factor {
					extra = math.MaxInt
					break
				}
				extra *= factor
			}
			if total > math.MaxInt-extra {
				total = math.MaxInt
			} else {
				total += extra
			}
		}
		if len(plan) == maxRetained {
			continue
		}
	applicable:
		for _, suite := range legacyCandidates {
			for _, tls13Suite := range tls13Candidates {
				add(version, suite, tls13Suite, signatureCandidates)
				if len(plan) == maxRetained {
					break applicable
				}
			}
		}
		if version == tls.VersionTLS13 && explicitLegacy {
			for _, suite := range suites {
				if len(plan) == maxRetained {
					break
				}
				add(version, suite, 0, signatureCandidates)
			}
		} else if version != 0 && version != tls.VersionTLS13 && explicitTLS13 {
			for _, suite := range tls13Suites {
				if len(plan) == maxRetained {
					break
				}
				add(version, 0, suite, signatureCandidates)
			}
		}
		if version != 0 && version < tls.VersionTLS12 && explicitSignatures {
			for _, suite := range suites {
				if len(plan) == maxRetained {
					break
				}
				add(version, suite, 0, signatures)
			}
		}
	}
	return plan, total
}

func recordLocalLimit(ctx context.Context, result *DiscoveryResult, observation DiscoveryObservation, detail string) bool {
	if err := ctx.Err(); err != nil {
		result.Stopped = err.Error()
		return false
	}
	observation.Outcome, observation.Detail = DiscoveryInapplicable, detail
	observation.Actual = initialTLSResult(result.Backend)
	result.Observations = append(result.Observations, observation)
	return true
}

func containsWarning(warnings []string, warning string) bool {
	for _, existing := range warnings {
		if existing == warning {
			return true
		}
	}
	return false
}

func discoverHandshake(ctx context.Context, address, hostname string, roots *x509.CertPool, skip bool, curves []tls.CurveID, ciphers []uint16, min, max uint16, observation DiscoveryObservation) (DiscoveryObservation, bool) {
	observation.Actual = initialTLSResult(BackendGo)
	observation.Verification.Status = StatusNotAttempted
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		observation.Outcome, observation.Detail = discoveryError(err), err.Error()
		observation.FailureStage = StageConnection
		return observation, false
	}
	var verifiedState tls.ConnectionState
	conn := tls.Client(raw, &tls.Config{
		ServerName: hostname, RootCAs: roots, InsecureSkipVerify: true,
		MinVersion: min, MaxVersion: max,
		CipherSuites: ciphers, CurvePreferences: curves,
		VerifyConnection: func(state tls.ConnectionState) error {
			verifiedState = state
			if skip {
				observation.Verification.Status = StatusUnverified
				observation.Verification.Reason = "certificate and hostname verification disabled"
				return nil
			}
			if len(state.PeerCertificates) == 0 {
				observation.Verification.Status = StatusFailed
				err := errors.New("server did not present a certificate")
				observation.Verification.Reason = err.Error()
				return err
			}
			intermediates := x509.NewCertPool()
			for _, cert := range state.PeerCertificates[1:] {
				intermediates.AddCert(cert)
			}
			chains, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
				DNSName: hostname, Roots: roots, Intermediates: intermediates,
			})
			if err != nil {
				observation.Verification.Status = StatusFailed
				observation.Verification.Reason = err.Error()
				return err
			}
			verifiedState.VerifiedChains = chains
			observation.Verification.Status = StatusSucceeded
			return nil
		},
	})
	defer conn.Close()
	err = conn.HandshakeContext(ctx)
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		state.PeerCertificates = verifiedState.PeerCertificates
	}
	state.VerifiedChains = verifiedState.VerifiedChains
	populateTLSResult(&observation.Actual, state)
	if state.CipherSuite == 0 {
		observation.Actual.CipherSuite = ""
	}
	if err != nil {
		observation.Actual.Status = StatusFailed
		populateCertificateObservations(&observation.Actual, observation.Verification)
		observation.FailureStage = StageTLS
		if observation.Verification.Status == StatusFailed {
			observation.FailureStage = StageVerification
		}
		observation.Outcome, observation.Detail = discoveryError(err), err.Error()
		return observation, true
	}
	observation.Actual.Status = StatusSucceeded
	populateCertificateObservations(&observation.Actual, observation.Verification)
	if observation.CipherSuite != 0 && state.Version == tls.VersionTLS13 {
		observation.Outcome = DiscoveryInconclusive
		observation.Detail = "TLS 1.3 negotiated; the requested older cipher suite was not tested"
		return observation, true
	}
	if (observation.Version != 0 && state.Version == 0) ||
		((observation.CipherSuite != 0 || observation.TLS13CipherSuite != 0) && state.CipherSuite == 0) ||
		(observation.Group != 0 && state.CurveID == 0) {
		observation.Outcome = DiscoveryInconclusive
		observation.Detail = "observations needed to verify the requested parameters are unavailable"
		return observation, true
	}
	if (observation.Version != 0 && state.Version != observation.Version) ||
		(observation.CipherSuite != 0 && state.CipherSuite != observation.CipherSuite) ||
		(observation.TLS13CipherSuite != 0 && state.CipherSuite != observation.TLS13CipherSuite) ||
		(observation.Group != 0 && state.CurveID != observation.Group) {
		observation.Outcome = DiscoveryMismatch
		observation.Detail = "negotiated parameters did not exactly match the request"
		return observation, true
	}
	observation.Outcome = DiscoveryAccepted
	return observation, true
}

func discoveryError(err error) DiscoveryOutcome {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || isVerificationError(err) {
		return DiscoveryInconclusive
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return DiscoveryInconclusive
	}
	message := err.Error()
	for _, alert := range []string{"handshake failure", "protocol version", "insufficient security"} {
		if strings.Contains(message, "remote error: tls: "+alert) {
			return DiscoveryRejected
		}
	}
	return DiscoveryInconclusive
}
