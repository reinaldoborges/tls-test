package httpscheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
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
}

// DiscoveryObservation records one attempted or locally inapplicable TLS
// parameter combination.
type DiscoveryObservation struct {
	Version          uint16
	CipherSuite      uint16
	TLS13CipherSuite uint16
	Group            tls.CurveID
	Actual           TLSResult
	Outcome          DiscoveryOutcome
	Detail           string
}

// DiscoveryResult contains the observations and limits for a discovery run.
type DiscoveryResult struct {
	Backend       Backend
	Observations  []DiscoveryObservation
	Stopped       string
	Warnings      []string
	MaxAttempts   int
	MaxDuration   time.Duration
	DisableHybrid bool
}

// Discover performs only direct, fresh TLS handshakes, never HTTP requests.
func (s *Service) Discover(ctx context.Context, config DiscoveryConfig) DiscoveryResult {
	result := DiscoveryResult{Backend: SelectedBackend(config.Config.Backend), MaxAttempts: config.MaxAttempts, MaxDuration: config.MaxDuration, DisableHybrid: config.Config.TLS.DisableHybrid}
	if err := ValidateBackend(config.Config.Backend); err != nil {
		result.Stopped = err.Error()
		return result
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
	if err := config.Config.TLS.validateSignatureSchemes(maxVersion); err != nil {
		result.Stopped = "local limitation: " + err.Error()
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
	if olderActive {
		validationOptions := config.Config.TLS
		if !config.DefaultVersions {
			validationOptions.Versions = config.Versions
		}
		cipherWarnings, err := validationOptions.validateCiphers(minVersion, maxVersion)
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
	ctx, cancel := context.WithTimeout(ctx, result.MaxDuration)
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
	for _, version := range versions {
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
					if err := ctx.Err(); err != nil {
						result.Stopped = err.Error()
						return result
					}
					if len(result.Observations) >= result.MaxAttempts {
						result.Stopped = "attempt limit reached; remaining combinations were not tested"
						return result
					}
					observation := DiscoveryObservation{
						Version: version, CipherSuite: legacySuite,
						TLS13CipherSuite: tls13Suite, Group: group,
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
					min, max, _, err := options.versionRange()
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
					} else {
						attemptCtx, attemptCancel := context.WithTimeout(ctx, DiscoveryAttemptTimeout)
						observation = discoverHandshake(attemptCtx, address, target.Hostname(), roots, config.Config.SkipVerification, curves, ciphers, min, max, observation)
						attemptCancel()
					}
					result.Observations = append(result.Observations, observation)
					if err := ctx.Err(); err != nil {
						result.Stopped = err.Error()
						return result
					}
				}
			}
		}
		if version == tls.VersionTLS13 && config.Config.TLS.CipherSuites != nil {
			for _, legacySuite := range suites {
				for _, group := range groups {
					observation := DiscoveryObservation{
						Version: version, CipherSuite: legacySuite, Group: group,
					}
					if !recordLocalLimit(ctx, &result, observation,
						"TLS 1.0–1.2 cipher suite is not applicable to TLS 1.3") {
						return result
					}
				}
			}
		} else if version != 0 && version != tls.VersionTLS13 &&
			config.Config.TLS.TLS13CipherSuites != nil {
			for _, tls13Suite := range tls13Suites {
				for _, group := range groups {
					observation := DiscoveryObservation{
						Version: version, TLS13CipherSuite: tls13Suite, Group: group,
					}
					if !recordLocalLimit(ctx, &result, observation,
						"TLS 1.3 cipher suite is not applicable to the selected TLS version") {
						return result
					}
				}
			}
		}
	}
	return result
}

func recordLocalLimit(ctx context.Context, result *DiscoveryResult, observation DiscoveryObservation, detail string) bool {
	if err := ctx.Err(); err != nil {
		result.Stopped = err.Error()
		return false
	}
	if len(result.Observations) >= result.MaxAttempts {
		result.Stopped = "attempt limit reached; remaining combinations were not tested"
		return false
	}
	observation.Outcome, observation.Detail = DiscoveryLocalLimit, detail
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

func discoverHandshake(ctx context.Context, address, hostname string, roots *x509.CertPool, skip bool, curves []tls.CurveID, ciphers []uint16, min, max uint16, observation DiscoveryObservation) DiscoveryObservation {
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		observation.Outcome, observation.Detail = discoveryError(err), err.Error()
		return observation
	}
	conn := tls.Client(raw, &tls.Config{
		ServerName: hostname, RootCAs: roots, InsecureSkipVerify: skip,
		MinVersion: min, MaxVersion: max,
		CipherSuites: ciphers, CurvePreferences: curves,
	})
	defer conn.Close()
	err = conn.HandshakeContext(ctx)
	state := conn.ConnectionState()
	populateTLSResult(&observation.Actual, state)
	if state.CipherSuite == 0 {
		observation.Actual.CipherSuite = ""
	}
	if err != nil {
		observation.Outcome, observation.Detail = discoveryError(err), err.Error()
		return observation
	}
	if observation.CipherSuite != 0 && state.Version == tls.VersionTLS13 {
		observation.Outcome = DiscoveryInconclusive
		observation.Detail = "TLS 1.3 negotiated; the requested older cipher suite was not tested"
		return observation
	}
	if (observation.Version != 0 && state.Version != observation.Version) ||
		(observation.CipherSuite != 0 && state.CipherSuite != observation.CipherSuite) ||
		(observation.TLS13CipherSuite != 0 && state.CipherSuite != observation.TLS13CipherSuite) ||
		(observation.Group != 0 && state.CurveID != observation.Group) {
		observation.Outcome = DiscoveryInconclusive
		observation.Detail = "negotiated parameters did not exactly match the request"
		return observation
	}
	observation.Outcome = DiscoveryAccepted
	return observation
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
