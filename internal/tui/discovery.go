package tui

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

type discoveryService interface {
	Discover(context.Context, httpscheck.DiscoveryConfig) httpscheck.DiscoveryResult
}

type discoveryMsg httpscheck.DiscoveryResult

func (m Model) startDiscovery() (tea.Model, tea.Cmd) {
	service, ok := m.service.(discoveryService)
	if !ok {
		m.discoveryConfig = httpscheck.DiscoveryConfig{Config: m.reportInputs(httpscheck.TLSOptions{})}
		m.discovery = &httpscheck.DiscoveryResult{Stopped: "discovery is unavailable"}
		m.result = nil
		return m, nil
	}
	options, err := parseTLSInputs(m.tlsInputs)
	var versions []uint16
	if err == nil {
		versions, err = parseDiscoveryVersions(m.tlsInputs[7].Value())
	}
	m.discoveryConfig = httpscheck.DiscoveryConfig{Config: m.reportInputs(options), Versions: versions}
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
	mode := m.trust
	if mode == trustUnverified {
		m.trust = trustSystem
	}
	config := httpscheck.DiscoveryConfig{
		Config:   httpscheck.Config{URL: m.input.Value(), TLS: options, TrustOnlyCustomRoots: mode == trustCustomOnly, SkipVerification: mode == trustUnverified},
		Versions: versions,
	}
	path := m.caInput.Value()
	caPEM := append([]byte(nil), m.embeddedCAPEM...)
	hasCAPEM := m.hasEmbeddedCA
	return m, func() tea.Msg {
		defer cancel()
		if mode.usesCA() {
			if hasCAPEM {
				config.Config.AdditionalCAPEM = caPEM
			} else {
				certificates, err := readCAFile(path)
				if err != nil {
					return discoveryMsg(httpscheck.DiscoveryResult{Stopped: "local trust error: " + err.Error()})
				}
				config.Config.AdditionalCAPEM = certificates
			}
		}
		return discoveryMsg(service.Discover(ctx, config))
	}
}

func parseDiscoveryVersions(value string) ([]uint16, error) {
	if strings.TrimSpace(value) == "" {
		return nil, fmt.Errorf("select discovery versions explicitly")
	}
	var versions []uint16
	seen := map[uint16]bool{}
	for _, name := range strings.Split(value, ",") {
		var version uint16
		switch strings.TrimSpace(name) {
		case "1.0":
			version = tls.VersionTLS10
		case "1.1":
			version = tls.VersionTLS11
		case "1.2":
			version = tls.VersionTLS12
		case "1.3":
			version = tls.VersionTLS13
		default:
			return nil, fmt.Errorf("invalid discovery version %q", name)
		}
		if seen[version] {
			return nil, fmt.Errorf("duplicate discovery version %q", name)
		}
		seen[version] = true
		versions = append(versions, version)
	}
	return versions, nil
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
		}
		fmt.Fprintf(content, "Requested %s / %s / %s: %s\n", tls.VersionName(observation.Version), suite, group, observation.Outcome)
		fmt.Fprintf(content, "  Actual %s / %s / %s\n", availableOrUnavailable(observation.Actual.Version), availableOrUnavailable(observation.Actual.CipherSuite), actualGroup)
		if observation.Detail != "" {
			fmt.Fprintf(content, "  %s\n", observation.Detail)
		}
	}
	if result.Stopped != "" {
		fmt.Fprintf(content, "Stopped: %s\n", result.Stopped)
	}
}
