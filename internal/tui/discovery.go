package tui

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"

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
