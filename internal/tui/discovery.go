package tui

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/discoveryversions"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

type discoveryService interface {
	Discover(context.Context, httpscheck.DiscoveryConfig) httpscheck.DiscoveryResult
}

type discoveryMsg httpscheck.DiscoveryResult

func (m Model) startDiscovery() (tea.Model, tea.Cmd) {
	service, ok := m.service.(discoveryService)
	if !ok {
		m.discoveryConfig = httpscheck.DiscoveryConfig{Config: m.inputSnapshot(httpscheck.TLSOptions{}).httpsConfig()}
		m.discovery = &httpscheck.DiscoveryResult{Backend: m.discoveryConfig.Config.Backend, Stopped: "discovery is unavailable"}
		m.result = nil
		return m, nil
	}
	options, err := m.tlsOptions()
	snapshot := m.inputSnapshot(options)
	config := httpscheck.DiscoveryConfig{Config: snapshot.httpsConfig()}
	if err == nil {
		config, err = snapshot.discoveryConfig()
	}
	m.discoveryConfig = config
	if err != nil {
		m.discovery = &httpscheck.DiscoveryResult{Backend: config.Config.Backend, Stopped: err.Error()}
		m.result = nil
		return m, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancelDiscovery = cancel
	m.running = true
	m.result, m.discovery = nil, nil
	m.scroll = 0
	if m.trust == trustUnverified {
		m.trust = trustSystem
	}
	caPEM := append([]byte(nil), m.embeddedCAPEM...)
	return m, func() tea.Msg {
		defer cancel()
		if config.Config.CustomCARequested {
			if snapshot.hasEmbeddedCA {
				config.Config.AdditionalCAPEM = caPEM
			} else {
				certificates, err := readCAFile(snapshot.caPath)
				if err != nil {
					return discoveryMsg(httpscheck.DiscoveryResult{Backend: config.Config.Backend, Stopped: "local trust error: " + err.Error()})
				}
				config.Config.AdditionalCAPEM = certificates
			}
		}
		return discoveryMsg(service.Discover(ctx, config))
	}
}

func (s inputSnapshot) discoveryConfig() (httpscheck.DiscoveryConfig, error) {
	if s.settings.VersionMode == "default" {
		return httpscheck.DiscoveryConfig{Config: s.httpsConfig(), DefaultVersions: true}, nil
	}
	if s.settings.VersionMode != "" {
		versions, err := s.settings.ActiveVersions()
		return httpscheck.DiscoveryConfig{Config: s.httpsConfig(), Versions: versions}, err
	}
	versions, err := parseDiscoveryVersions(s.discoveryVersions)
	return httpscheck.DiscoveryConfig{Config: s.httpsConfig(), Versions: versions}, err
}

func parseDiscoveryVersions(value string) ([]uint16, error) {
	if strings.TrimSpace(value) == "" {
		return nil, fmt.Errorf("select discovery versions explicitly")
	}
	versions, err := discoveryversions.Parse(value)
	if err != nil {
		parseError, ok := err.(*discoveryversions.ParseError)
		if !ok {
			return nil, err
		}
		switch parseError.Kind {
		case discoveryversions.InvalidToken:
			return nil, fmt.Errorf("invalid discovery version %q", parseError.OriginalToken)
		case discoveryversions.DuplicateToken:
			return nil, fmt.Errorf("duplicate discovery version %q", parseError.OriginalToken)
		default:
			return nil, err
		}
	}
	return versions, err
}

func (m Model) discoveryCombinationCount() (int, bool) {
	versions := []uint16{0}
	if m.versionMode == "explicit" {
		selected, err := parseDiscoveryVersions(m.versionSelections)
		if err != nil || len(selected) == 0 {
			return 0, false
		}
		versions = selected
	} else if m.versionMode == "" && m.tlsInputs[7].Value() != "" {
		selected, err := parseDiscoveryVersions(m.tlsInputs[7].Value())
		if err != nil || len(selected) == 0 {
			return 0, false
		}
		versions = selected
	}
	legacySuites, explicitLegacySuites, err := testconfig.ParseCipherSuites(m.tlsInputs[2].Value())
	if err != nil {
		return 0, false
	}
	tls13Suites, _, err := testconfig.ParseTLS13CipherSuites(m.tls13CipherSuites)
	if err != nil {
		return 0, false
	}
	groups, explicitGroups, err := testconfig.ParseGroups(m.tlsInputs[5].Value())
	if err != nil || explicitGroups && len(groups) == 0 {
		return 0, false
	}
	legacySuiteCount, tls13SuiteCount, groupCount := 1, 1, 1
	if explicitLegacySuites {
		legacySuiteCount = max(1, len(legacySuites))
	}
	if m.tls13CipherSuiteMode == "explicit" {
		tls13SuiteCount = max(1, len(tls13Suites))
	}
	if explicitGroups {
		groupCount = len(groups)
	}
	signatureCount, inactiveSignatureCount := 1, 0
	if m.signatureMode == "explicit" {
		schemes, _, err := httpscheck.ParseSignatureSchemes(m.signatureSelections)
		if err != nil || len(schemes) == 0 {
			return 0, false
		}
		inactiveSignatureCount = len(schemes)
		activeVersions, err := (testconfig.TLSSettings{
			Minimum: m.tlsInputs[0].Value(), Maximum: m.tlsInputs[1].Value(),
			VersionMode: m.versionMode, Versions: m.versionSelections,
		}).ActiveVersions()
		if err != nil {
			return 0, false
		}
		if m.configOperation == testconfig.DiscoveryOperation && m.versionMode == "" && m.tlsInputs[7].Value() != "" {
			activeVersions, err = parseDiscoveryVersions(m.tlsInputs[7].Value())
			if err != nil {
				return 0, false
			}
		}
		for _, version := range activeVersions {
			if version >= tls.VersionTLS12 {
				signatureCount = len(schemes)
				break
			}
		}
	}
	combinations := 0
	for _, version := range versions {
		versionSignatureCount := signatureCount
		if version != 0 && version < tls.VersionTLS12 {
			versionSignatureCount = 1
		}
		switch version {
		case 0:
			combinations += legacySuiteCount * tls13SuiteCount * groupCount * versionSignatureCount
		case tls.VersionTLS13:
			combinations += tls13SuiteCount * groupCount * versionSignatureCount
			if explicitLegacySuites {
				combinations += legacySuiteCount * groupCount * versionSignatureCount
			}
		default:
			combinations += legacySuiteCount * groupCount * versionSignatureCount
			if m.tls13CipherSuiteMode == "explicit" {
				combinations += tls13SuiteCount * groupCount * versionSignatureCount
			}
			if version < tls.VersionTLS12 {
				combinations += legacySuiteCount * groupCount * inactiveSignatureCount
			}
		}
	}
	return combinations, true
}

func writeDiscovery(content *strings.Builder, result httpscheck.DiscoveryResult) {
	fmt.Fprintf(content, "Backend: %s\n", httpscheck.SelectedBackend(result.Backend))
	fmt.Fprintf(content, "\nDiscovery: max %d attempts, %s total, %s per attempt.\n", result.MaxAttempts, result.MaxDuration, httpscheck.DiscoveryAttemptTimeout)
	if result.PlannedKnown {
		fmt.Fprintf(content, "Processed %d/%d combinations; %d handshakes; %d unattempted; elapsed %s.\n",
			max(0, result.Planned-result.Unattempted), result.Planned, result.Attempted, result.Unattempted, result.Elapsed.Round(time.Millisecond))
	} else {
		fmt.Fprintf(content, "%d handshakes; planned and unattempted combinations unknown; elapsed %s.\n",
			result.Attempted, result.Elapsed.Round(time.Millisecond))
	}
	for _, outcome := range []httpscheck.DiscoveryOutcome{
		httpscheck.DiscoveryAccepted, httpscheck.DiscoveryMismatch, httpscheck.DiscoveryRejected,
		httpscheck.DiscoveryInconclusive, httpscheck.DiscoveryLocalLimit, httpscheck.DiscoveryInapplicable,
	} {
		if count := result.OutcomeCounts[outcome]; count > 0 {
			fmt.Fprintf(content, "%s: %d\n", outcome, count)
		}
	}
	content.WriteString("Only selected combinations are tested. Go cannot enforce explicit TLS 1.3 cipher suites; those combinations are reported as local limitations. A rejection is not server-wide non-support.\n")
	for _, warning := range result.Warnings {
		fmt.Fprintln(content, warning)
	}
	for _, observation := range result.Observations {
		legacySuite, tls13Suite, group := "default (subject to restrictions)", "default", "default"
		if result.DisableHybrid {
			group = "classical only (hybrids disabled)"
		}
		if observation.CipherSuite != 0 {
			legacySuite = tls.CipherSuiteName(observation.CipherSuite)
		}
		if observation.TLS13CipherSuite != 0 {
			tls13Suite = httpscheck.TLS13CipherSuiteName(observation.TLS13CipherSuite)
		} else if observation.CipherSuite&0xff00 == 0x1300 {
			tls13Suite = httpscheck.TLS13CipherSuiteName(observation.CipherSuite)
			legacySuite = "not applicable"
		}
		if observation.Group != 0 {
			group = observation.Group.String()
		}
		actualGroup := observedReportValue(observation.Actual.NegotiatedGroup)
		fmt.Fprintf(content, "Outcome: %s\n", observation.Outcome)
		version := "default offer"
		if observation.Version != 0 {
			version = tls.VersionName(observation.Version)
		}
		fmt.Fprintf(content, "Requested TLS version: %s\n", version)
		fmt.Fprintf(content, "Requested TLS 1.0–1.2 cipher suite: %s\n", legacySuite)
		fmt.Fprintf(content, "Requested TLS 1.3 cipher suite: %s\n", tls13Suite)
		fmt.Fprintf(content, "Requested key exchange group: %s\n", group)
		signature := "default"
		if observation.SignatureScheme != 0 {
			signature = fmt.Sprintf("%#04x", observation.SignatureScheme)
			for _, scheme := range httpscheck.SignatureSchemeCatalog() {
				if scheme.ID == observation.SignatureScheme {
					signature = scheme.Name
					break
				}
			}
		}
		fmt.Fprintf(content, "Requested TLS signature scheme: %s\n", signature)
		fmt.Fprintf(content, "Actual TLS version: %s\n", observedReportValueOrLegacy(observation.Actual.VersionObservation, observation.Actual.Version))
		fmt.Fprintf(content, "Actual cipher suite: %s\n", observedReportValueOrLegacy(observation.Actual.CipherSuiteObservation, observation.Actual.CipherSuite))
		fmt.Fprintf(content, "Actual key exchange group: %s\n", actualGroup)
		fmt.Fprintf(content, "Verification: %s\n", reportValue(string(observation.Verification.Status)))
		if observation.Verification.Reason != "" {
			fmt.Fprintf(content, "Verification reason: %s\n", observation.Verification.Reason)
		}
		if observation.FailureStage != "" {
			fmt.Fprintf(content, "Failure stage: %s\n", observation.FailureStage)
		}
		if observation.Detail != "" {
			fmt.Fprintf(content, "  %s\n", observation.Detail)
		}
		writeDiscoveryTLSDetails(content, observation.Actual)
	}
	for _, pending := range result.UnattemptedCombinations {
		group, signature := "default", "default"
		if pending.Group != 0 {
			group = pending.Group.String()
		}
		if pending.SignatureScheme != 0 {
			signature = fmt.Sprintf("%#04x", pending.SignatureScheme)
		}
		fmt.Fprintf(content, "Unattempted: version=%s, legacy suite=%s, TLS 1.3 suite=%s, group=%s, signature=%s\n",
			discoveryVersion(pending.Version), discoverySuite(pending.CipherSuite),
			discoverySuite(pending.TLS13CipherSuite), group, signature)
	}
	if result.UnattemptedTruncated {
		content.WriteString("Additional unattempted combinations omitted from this list.\n")
	}
	if result.Stopped != "" {
		fmt.Fprintf(content, "Stopped: %s\n", result.Stopped)
	}
}

func discoveryVersion(version uint16) string {
	if version == 0 {
		return "default"
	}
	return tls.VersionName(version)
}

func discoverySuite(suite uint16) string {
	if suite == 0 {
		return "default"
	}
	return tls.CipherSuiteName(suite)
}

func writeDiscoveryTLSDetails(content *strings.Builder, result httpscheck.TLSResult) {
	fmt.Fprintf(content, "  Actual TLS status: %s\n", reportValue(string(result.Status)))
	writeCipherAndGroupDetails(content, result, "  ")
	fmt.Fprintf(content, "  Key exchange classification: %s\n", exchangeReportValue(result, result.ExchangeClass))
	fmt.Fprintf(content, "  Key exchange components: %s\n", exchangeReportValue(result, strings.Join(result.ExchangeComponents, ", ")))
	fmt.Fprintf(content, "  TLS handshake signature scheme: %s\n", observedReportValue(result.HandshakeSignature))
	fmt.Fprintf(content, "  ALPN: %s\n", observedReportValueOrLegacy(result.ALPNObservation, result.ALPN))
	fmt.Fprintf(content, "  Session resumption: %s\n", observedReportValue(result.Resumption))
	if result.RevocationChecked {
		content.WriteString("  Certificate revocation: checked\n")
	} else {
		content.WriteString("  Certificate revocation: not checked\n")
	}
	writeTLSCertificateDetails(content, result, "  ")
}
