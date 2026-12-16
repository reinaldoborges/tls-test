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
)

type discoveryService interface {
	Discover(context.Context, httpscheck.DiscoveryConfig) httpscheck.DiscoveryResult
}

type discoveryMsg httpscheck.DiscoveryResult

func (m Model) startDiscovery() (tea.Model, tea.Cmd) {
	service, ok := m.service.(discoveryService)
	if !ok {
		m.discoveryConfig = httpscheck.DiscoveryConfig{Config: m.inputSnapshot(httpscheck.TLSOptions{}).httpsConfig()}
		m.discovery = &httpscheck.DiscoveryResult{Stopped: "discovery is unavailable"}
		m.result = nil
		return m, nil
	}
	options, err := parseTLSInputs(m.tlsInputs)
	snapshot := m.inputSnapshot(options)
	config := httpscheck.DiscoveryConfig{Config: snapshot.httpsConfig()}
	if err == nil {
		config, err = snapshot.discoveryConfig()
	}
	m.discoveryConfig = config
	if err != nil {
		m.discovery = &httpscheck.DiscoveryResult{Stopped: err.Error()}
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
					return discoveryMsg(httpscheck.DiscoveryResult{Stopped: "local trust error: " + err.Error()})
				}
				config.Config.AdditionalCAPEM = certificates
			}
		}
		return discoveryMsg(service.Discover(ctx, config))
	}
}

func (s inputSnapshot) discoveryConfig() (httpscheck.DiscoveryConfig, error) {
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

func writeDiscovery(content *strings.Builder, result httpscheck.DiscoveryResult) {
	fmt.Fprintf(content, "\nDiscovery: max %d attempts, %s total, %s per attempt.\n", result.MaxAttempts, result.MaxDuration, httpscheck.DiscoveryAttemptTimeout)
	content.WriteString("Only selected combinations are tested; TLS 1.3 cipher enumeration is unsupported. A rejection is not server-wide non-support.\n")
	for _, warning := range result.Warnings {
		fmt.Fprintln(content, warning)
	}
	for _, observation := range result.Observations {
		suite, group := "default (subject to restrictions)", "default"
		if result.DisableHybrid {
			group = "classical only (hybrids disabled)"
		}
		if observation.CipherSuite != 0 {
			suite = tls.CipherSuiteName(observation.CipherSuite)
		}
		if observation.Group != 0 {
			group = observation.Group.String()
		}
		actualGroup := "unavailable"
		if observation.Actual.NegotiatedGroup.Available {
			actualGroup = observation.Actual.NegotiatedGroup.Value
		} else if observation.Actual.NegotiatedGroup.Reason != "" {
			actualGroup += " (" + observation.Actual.NegotiatedGroup.Reason + ")"
		}
		fmt.Fprintf(content, "Outcome: %s\n", observation.Outcome)
		fmt.Fprintf(content, "Requested TLS version: %s\n", tls.VersionName(observation.Version))
		fmt.Fprintf(content, "Requested cipher suite: %s\n", suite)
		fmt.Fprintf(content, "Requested key exchange group: %s\n", group)
		fmt.Fprintf(content, "Actual TLS version: %s\n", availableOrUnavailable(observation.Actual.Version))
		fmt.Fprintf(content, "Actual cipher suite: %s\n", availableOrUnavailable(observation.Actual.CipherSuite))
		fmt.Fprintf(content, "Actual negotiated group: %s\n", actualGroup)
		if observation.Detail != "" {
			fmt.Fprintf(content, "  %s\n", observation.Detail)
		}
		writeDiscoveryTLSDetails(content, observation.Actual)
	}
	if result.Stopped != "" {
		fmt.Fprintf(content, "Stopped: %s\n", result.Stopped)
	}
}

func writeDiscoveryTLSDetails(content *strings.Builder, result httpscheck.TLSResult) {
	fmt.Fprintf(content, "  Actual TLS status: %s\n", reportValue(string(result.Status)))
	fmt.Fprintf(content, "  Key exchange classification: %s\n", availableOrUnavailable(result.ExchangeClass))
	fmt.Fprintf(content, "  Key exchange components: %s\n", availableOrUnavailable(strings.Join(result.ExchangeComponents, ", ")))
	if result.HandshakeSignature.Available {
		fmt.Fprintf(content, "  Signature scheme: %s\n", result.HandshakeSignature.Value)
	} else if result.HandshakeSignature.Reason != "" {
		fmt.Fprintf(content, "  Signature scheme: unavailable (%s)\n", result.HandshakeSignature.Reason)
	} else {
		content.WriteString("  Signature scheme: unavailable\n")
	}
	fmt.Fprintf(content, "  ALPN: %s\n", availableOrNone(result.ALPN))
	if result.RevocationChecked {
		content.WriteString("  Certificate revocation: checked\n")
	} else {
		content.WriteString("  Certificate revocation: not checked\n")
	}
	if len(result.PeerCertificates) == 0 {
		content.WriteString("  Peer certificates: unavailable\n")
	} else {
		fmt.Fprintf(content, "  Peer certificates: %d\n", len(result.PeerCertificates))
		for _, cert := range result.PeerCertificates {
			fmt.Fprintf(content, "    Subject: %s\n", cert.Subject)
			fmt.Fprintf(content, "    Issuer: %s\n", cert.Issuer)
			fmt.Fprintf(content, "    Certificate public key: %s; certificate signature: %s\n", cert.PublicKey, cert.Signature)
			fmt.Fprintf(content, "    Valid: %s through %s\n", cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339))
			if len(cert.DNSNames) > 0 {
				fmt.Fprintf(content, "    DNS names: %s\n", strings.Join(cert.DNSNames, ", "))
			}
		}
	}
	if len(result.VerifiedChains) == 0 {
		content.WriteString("  Verified chains: unavailable\n")
		return
	}
	fmt.Fprintf(content, "  Verified chains: %d\n", len(result.VerifiedChains))
	for chainIndex, chain := range result.VerifiedChains {
		fmt.Fprintf(content, "    Chain %d:\n", chainIndex+1)
		for _, cert := range chain {
			fmt.Fprintf(content, "      %s\n", cert.Subject)
		}
	}
}
