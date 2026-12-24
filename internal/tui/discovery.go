package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

type discoveryService = operation.DiscoveryOperation
type discoveryMsg operation.DiscoveryResult

func (m Model) startDiscovery() (tea.Model, tea.Cmd) {
	service, ok := m.service.(discoveryService)
	if !ok {
		m.discoveryConfig = operation.DiscoveryRequest{HTTPS: operation.HTTPSRequest{URL: m.input.Value()}}
		m.discovery = &operation.DiscoveryResult{Stopped: "discovery is unavailable"}
		return m, nil
	}
	offer, err := m.tlsOptions()
	snapshot := m.inputSnapshot(offer)
	request, requestErr := snapshot.discoveryConfig()
	if err == nil {
		err = requestErr
	}
	m.discoveryConfig = request
	if err != nil {
		m.discovery = &operation.DiscoveryResult{Stopped: err.Error()}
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
		if request.HTTPS.Trust == operation.TrustSystemAndCustom || request.HTTPS.Trust == operation.TrustCustomOnly {
			if snapshot.hasEmbeddedCA {
				request.HTTPS.AdditionalCAPEM = caPEM
			} else {
				certificates, err := readCAFile(snapshot.caPath)
				if err != nil {
					return discoveryMsg(operation.DiscoveryResult{Stopped: "local trust error: " + err.Error()})
				}
				request.HTTPS.AdditionalCAPEM = certificates
			}
		}
		if err := operation.ValidateHTTPSRequest(request.HTTPS); err != nil {
			return discoveryMsg(operation.DiscoveryResult{Stopped: err.Error()})
		}
		return discoveryMsg(service.Discover(ctx, request))
	}
}

func (s inputSnapshot) discoveryConfig() (operation.DiscoveryRequest, error) {
	request, err := s.httpsRequest()
	if err != nil {
		return operation.DiscoveryRequest{}, err
	}
	offer := request.Offer
	if s.settings.VersionMode == "explicit" {
		offer.Versions, err = s.settings.ActiveVersions()
	} else if s.settings.VersionMode != "default" && strings.TrimSpace(s.discoveryVersions) != "" {
		offer.Versions, err = parseDiscoveryVersions(s.discoveryVersions)
	}
	if err != nil {
		return operation.DiscoveryRequest{}, err
	}
	if len(offer.Versions) == 0 && s.settings.VersionMode != "default" {
		return operation.DiscoveryRequest{}, fmt.Errorf("select discovery versions explicitly")
	}
	return operation.DiscoveryRequest{
		HTTPS:  request,
		Offers: []operation.Offer{offer},
	}, nil
}

func parseDiscoveryVersions(value string) ([]operation.TLSVersion, error) {
	if strings.TrimSpace(value) == "" {
		return nil, fmt.Errorf("select discovery versions explicitly")
	}
	versions, err := operation.ParseTLSVersions(value)
	if parseErr, ok := err.(*operation.VersionParseError); ok {
		switch parseErr.Kind {
		case operation.VersionInvalid:
			return nil, fmt.Errorf("invalid discovery version %q", parseErr.OriginalToken)
		case operation.VersionDuplicate:
			return nil, fmt.Errorf("duplicate discovery version %q", parseErr.OriginalToken)
		}
	}
	return versions, err
}

func (m Model) discoveryCombinationCount() (int, bool) {
	versions := []operation.TLSVersion{""}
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
	groupSelections := m.groupSelections
	if groupSelections == "" {
		groupSelections = m.tlsInputs[5].Value()
	}
	groups, explicitGroups, err := testconfig.ParseGroups(groupSelections)
	if err != nil || explicitGroups && len(groups) == 0 {
		return 0, false
	}
	legacySuiteCount, tls13SuiteCount, groupCount := 1, 1, 1
	if m.cipherMode == "explicit" || m.cipherMode == "" && explicitLegacySuites {
		legacySuiteCount = max(1, len(legacySuites))
	}
	if m.tls13CipherSuiteMode == "explicit" {
		tls13SuiteCount = max(1, len(tls13Suites))
	}
	if m.groupMode == "explicit" || explicitGroups {
		groupCount = len(groups)
	}
	signatureCount, inactiveSignatureCount := 1, 0
	if m.signatureMode == "explicit" {
		schemes, err := operation.ParseOfferNames(m.signatureSelections)
		if err != nil || len(schemes) == 0 {
			return 0, false
		}
		inactiveSignatureCount = len(schemes)
		signatureCount = len(schemes)
	}
	combinations := 0
	for _, version := range versions {
		versionSignatureCount := signatureCount
		if version != "" && version != operation.TLS12 && version != operation.TLS13 {
			versionSignatureCount = 1
		}
		switch version {
		case "":
			combinations += legacySuiteCount * tls13SuiteCount * groupCount * versionSignatureCount
		case operation.TLS13:
			combinations += tls13SuiteCount * groupCount * versionSignatureCount
			if explicitLegacySuites {
				combinations += legacySuiteCount * groupCount * versionSignatureCount
			}
		default:
			combinations += legacySuiteCount * groupCount * versionSignatureCount
			if m.tls13CipherSuiteMode == "explicit" {
				combinations += tls13SuiteCount * groupCount * versionSignatureCount
			}
			if version == operation.TLS10 || version == operation.TLS11 {
				combinations += legacySuiteCount * groupCount * inactiveSignatureCount
			}
		}
	}
	return combinations, true
}

func writeDiscovery(content *strings.Builder, result operation.DiscoveryResult) {
	fmt.Fprintf(content, "\nDiscovery plan: max %d attempts, %s total.\n", result.MaxAttempts, result.MaxDuration)
	if result.PlannedKnown {
		fmt.Fprintf(content, "Processed %d/%d combinations; %d attempts; %d unattempted; elapsed %s.\n",
			max(0, result.Planned-result.Unattempted), result.Planned, result.Attempted,
			result.Unattempted, result.Elapsed.Round(time.Millisecond))
	} else {
		fmt.Fprintf(content, "%d attempts; planned and unattempted combinations unknown; elapsed %s.\n",
			result.Attempted, result.Elapsed.Round(time.Millisecond))
	}
	counts := result.OutcomeCounts
	if counts == nil {
		counts = make(map[operation.DiscoveryOutcome]int)
		for _, observation := range result.Observations {
			counts[observation.Outcome]++
		}
	}
	for _, outcome := range []operation.DiscoveryOutcome{
		operation.DiscoveryAccepted, operation.DiscoveryMismatch, operation.DiscoveryRejected,
		operation.DiscoveryInconclusive, operation.DiscoveryLocalLimit, operation.DiscoveryInapplicable,
	} {
		if count := counts[outcome]; count > 0 {
			fmt.Fprintf(content, "%s: %d\n", outcome, count)
		}
	}
	content.WriteString("Only selected combinations are tested. A rejection is not proof of non-support.\n")
	for _, warning := range result.Warnings {
		fmt.Fprintln(content, warning)
	}
	for _, observation := range result.Observations {
		offer := observation.Offer
		if offer.Versions == nil && observation.Version != "" {
			offer.Versions = []operation.TLSVersion{observation.Version}
		}
		fmt.Fprintf(content, "Outcome: %s\n", observation.Outcome)
		fmt.Fprintf(content, "Requested TLS version: %s\n", offerValues(offer.Versions))
		fmt.Fprintf(content, "Requested TLS 1.0–1.2 cipher suite: %s\n", offerValues(offer.CipherSuites))
		fmt.Fprintf(content, "Requested TLS 1.3 cipher suite: %s\n", offerValues(offer.TLS13CipherSuites))
		fmt.Fprintf(content, "Requested key exchange group: %s\n", offerValues(offer.Groups))
		fmt.Fprintf(content, "Requested TLS signature scheme: %s\n", offerValues(offer.SignatureSchemes))
		fmt.Fprintf(content, "Actual TLS version: %s\n", observedReportValueOrLegacy(observation.Actual.VersionObservation, observation.Actual.Version))
		fmt.Fprintf(content, "Actual cipher suite: %s\n", observedReportValueOrLegacy(observation.Actual.CipherSuiteObservation, observation.Actual.CipherSuite))
		fmt.Fprintf(content, "Actual key exchange group: %s\n", observedReportValue(observation.Actual.NegotiatedGroup))
		fmt.Fprintf(content, "Verification: %s\n", observation.Verification.Status)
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
	if result.Stopped != "" {
		fmt.Fprintf(content, "Stopped: %s\n", result.Stopped)
	}
}

func offerValues[T ~string](values []T) string {
	if len(values) == 0 {
		return "unspecified; no local default is assumed"
	}
	names := make([]string, len(values))
	for i, value := range values {
		names[i] = string(value)
	}
	return strings.Join(names, ", ")
}

func writeDiscoveryTLSDetails(content *strings.Builder, result operation.TLSHandshake) {
	fmt.Fprintf(content, "  Actual TLS status: %s\n", result.Status)
	fmt.Fprintf(content, "  Cipher algorithm: %s\n  Cipher key length: %s\n  Cipher mode: %s\n  Suite hash: %s\n  Group details: %s\n",
		observedReportValue(result.CipherAlgorithm), observedReportValue(result.CipherKeyLength),
		observedReportValue(result.CipherMode), observedReportValue(result.SuiteHash),
		observedReportValue(result.GroupDetails))
	fmt.Fprintf(content, "  Key exchange classification: %s\n  Key exchange components: %s\n",
		operationObservationValue(result.NegotiatedGroup, result.ExchangeClass),
		operationObservationValue(result.NegotiatedGroup, strings.Join(result.ExchangeComponents, ", ")))
	fmt.Fprintf(content, "  TLS handshake signature scheme: %s\n  ALPN: %s\n  Session resumption: %s\n",
		observedReportValue(result.HandshakeSignature),
		observedReportValueOrLegacy(result.ALPNObservation, result.ALPN),
		observedReportValue(result.Resumption))
	if result.RevocationChecked {
		content.WriteString("  Certificate revocation: checked\n")
	} else {
		content.WriteString("  Certificate revocation: not checked\n")
	}
	for _, certificate := range result.PeerCertificates {
		fmt.Fprintf(content, "  Peer certificate: %s; issuer: %s; validity: %s to %s\n",
			certificate.Subject, certificate.Issuer, certificate.NotBefore.Format(time.RFC3339), certificate.NotAfter.Format(time.RFC3339))
	}
	for chainIndex, chain := range result.VerifiedChains {
		fmt.Fprintf(content, "  Verified certificate chain %d:\n", chainIndex+1)
		for _, certificate := range chain {
			writeCertificateDetails(content, certificate, "    ")
		}
	}
}

func operationObservationValue(observation operation.Observation, legacy string) string {
	if legacy != "" {
		return legacy
	}
	return observedReportValue(observation)
}
