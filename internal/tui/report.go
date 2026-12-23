package tui

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/report"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

type inputSnapshot struct {
	url               string
	backend           httpscheck.Backend
	tls               httpscheck.TLSOptions
	trust             trustMode
	caPath            string
	hasEmbeddedCA     bool
	embeddedCAPEM     []byte
	settings          testconfig.TLSSettings
	operation         testconfig.Operation
	discoveryVersions string
}

func snapshotFromTestConfig(config testconfig.Config) inputSnapshot {
	snapshot := inputSnapshot{
		url: config.URL, backend: config.Backend, trust: trustModeForPolicy(config.TrustPolicy),
		settings: config.TLS, operation: config.Operation,
		discoveryVersions: config.DiscoveryVersions,
		embeddedCAPEM:     append([]byte(nil), config.AdditionalCAPEM...),
	}
	snapshot.hasEmbeddedCA = len(snapshot.embeddedCAPEM) > 0
	if snapshot.hasEmbeddedCA {
		snapshot.caPath = "[embedded CA certificates]"
	}
	return snapshot
}

func (m Model) inputSnapshot(options httpscheck.TLSOptions) inputSnapshot {
	snapshot := inputSnapshot{
		url: m.input.Value(), backend: httpscheck.SelectedBackend(m.backend), tls: options, trust: m.trust,
		caPath: m.caInput.Value(), hasEmbeddedCA: m.hasEmbeddedCA,
		embeddedCAPEM: append([]byte(nil), m.embeddedCAPEM...),
		settings: testconfig.TLSSettings{
			Minimum: m.tlsInputs[0].Value(), Maximum: m.tlsInputs[1].Value(),
			VersionMode: m.versionMode, Versions: m.versionSelections, VersionInitialized: m.versionInitialized, VersionSnapshot: m.versionSnapshot,
			CipherMode: m.cipherMode, CipherInitialized: m.cipherInitialized,
			CipherSuites: m.tlsInputs[2].Value(), AllowLegacy: m.tlsInputs[3].Value(),
			TLS13CipherSuiteMode: m.tls13CipherSuiteMode, TLS13CipherSuites: m.tls13CipherSuites,
			TLS13CipherSuiteInitialized: m.tls13CipherSuiteInitialized,
			TLS13CipherSuiteSnapshot:    m.tls13CipherSuiteSnapshot,
			AllowInsecure:               m.tlsInputs[4].Value(), Groups: m.tlsInputs[5].Value(),
			DisableHybrid: m.tlsInputs[6].Value(),
			SignatureMode: m.signatureMode, SignatureSchemes: m.signatureSelections,
			SignatureInitialized: m.signatureInitialized,
			GroupMode:            m.groupMode, GroupSelections: m.groupSelections,
		},
		operation: m.configOperation, discoveryVersions: m.tlsInputs[7].Value(),
	}
	value := strings.TrimSpace(m.tlsInputs[8].Value())
	if value == "" || strings.EqualFold(value, "default") {
		snapshot.settings.SignatureMode = "default"
	} else {
		snapshot.settings.SignatureMode = "explicit"
		if !strings.EqualFold(value, "none") {
			snapshot.settings.SignatureSchemes = value
		} else {
			snapshot.settings.SignatureSchemes = ""
		}
		snapshot.settings.SignatureInitialized = true
	}
	if snapshot.settings.VersionMode == "" && snapshot.settings.Minimum == "" &&
		snapshot.settings.Maximum == "" && snapshot.discoveryVersions == "" {
		snapshot.settings.VersionMode = "default"
	}
	if snapshot.settings.TLS13CipherSuiteMode == "" && snapshot.settings.TLS13CipherSuites == "" {
		snapshot.settings.TLS13CipherSuiteMode = "default"
	}
	return snapshot
}

func (s inputSnapshot) testConfig(caPEM []byte) testconfig.Config {
	return testconfig.Config{
		FormatVersion: testconfig.CurrentFormatVersion,
		Operation:     s.operation, Backend: httpscheck.SelectedBackend(s.backend), URL: s.url, TrustPolicy: trustPolicy(s.trust),
		AdditionalCAPEM: append([]byte(nil), caPEM...), TLS: s.settings,
		DiscoveryVersions: s.discoveryVersions,
	}
}

func (s inputSnapshot) httpsConfig() httpscheck.Config {
	return httpscheck.Config{
		URL:                  s.url,
		Backend:              httpscheck.SelectedBackend(s.backend),
		TLS:                  s.tls,
		SkipVerification:     s.trust == trustUnverified,
		TrustOnlyCustomRoots: s.trust == trustCustomOnly,
		CustomCARequested:    s.trust.usesCA(),
	}
}

func (m Model) startExport() (tea.Model, tea.Cmd) {
	if m.result == nil && m.discovery == nil {
		m.exportMessage = "No result to export."
		return m, nil
	}
	m.exportInput = textinput.New()
	m.exportInput.Prompt = "Destination: "
	m.exportInput.Placeholder = "path/to/report.md"
	m.exportInput.SetWidth(72)
	m.exporting, m.exportConfirm = true, false
	m.exportHeaders, m.exportQueries = false, false
	m.exportMessage = ""
	m.scroll = 0
	return m, m.exportInput.Focus()
}

func (m Model) updateExport(key tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if key.Mod&tea.ModCtrl != 0 && key.Code == 'g' {
		m.exporting = false
		m.exportMessage = "Export cancelled."
		return m, nil
	}
	if m.exportConfirm {
		switch key.Code {
		case 'y', 'Y':
			return m.saveReport(true)
		case 'n', 'N':
			m.exporting = false
			m.exportMessage = "Export cancelled; existing file unchanged."
		}
		return m, nil
	}
	if key.Mod&tea.ModCtrl != 0 {
		switch key.Code {
		case 'b':
			m.exportHeaders = !m.exportHeaders
			return m, nil
		case 'q':
			m.exportQueries = !m.exportQueries
			return m, nil
		}
	}
	if key.Code == tea.KeyEnter {
		return m.saveReport(false)
	}
	var cmd tea.Cmd
	m.exportInput, cmd = m.exportInput.Update(key)
	return m, cmd
}

func (m Model) saveReport(overwrite bool) (tea.Model, tea.Cmd) {
	path := m.exportInput.Value()
	if strings.TrimSpace(path) == "" {
		m.exportMessage = "A destination is required."
		return m, nil
	}
	options := report.Options{FullHeaders: m.exportHeaders, FullQueries: m.exportQueries}
	var content string
	var err error
	if m.result != nil {
		content, err = report.HTTPS(m.reportConfig, *m.result, options)
	} else {
		content, err = report.Discovery(m.discoveryConfig, *m.discovery, options)
	}
	if err == nil {
		err = report.Export(path, content, overwrite)
	}
	if errors.Is(err, os.ErrExist) && !overwrite {
		m.exportConfirm = true
		m.exportMessage = "Destination exists. Confirm overwrite? (y/n)"
		return m, nil
	}
	if err != nil {
		m.exportConfirm = false
		m.exportMessage = fmt.Sprintf("Export failed: %v", err)
		return m, nil
	}
	m.exporting = false
	m.exportMessage = "Report exported."
	return m, nil
}

func (m Model) exportContent() string {
	var out strings.Builder
	out.WriteString("Export Markdown report\n\n")
	if m.exportMessage != "" {
		fmt.Fprintf(&out, "%s\n\n", m.exportMessage)
	}
	out.WriteString(m.exportInput.View())
	if m.exportConfirm {
		out.WriteString("\n[ Overwrite ]    [ Cancel ]")
	}
	fmt.Fprintf(&out, "\nCtrl+B: full response headers: %t\nCtrl+Q: original URL queries: %t\n", m.exportHeaders, m.exportQueries)
	out.WriteString("WARNING: Full headers may contain URL queries and other sensitive data.\n")
	out.WriteString("WARNING: certificate and test details may still contain sensitive data.\n")
	out.WriteString("Enter exports; Ctrl+G cancels. Options reset for every export.\n")
	return out.String()
}
