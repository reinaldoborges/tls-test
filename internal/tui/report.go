package tui

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/report"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

type inputSnapshot struct {
	url               string
	offer             operation.Offer
	trust             trustMode
	caPath            string
	hasEmbeddedCA     bool
	embeddedCAPEM     []byte
	settings          testconfig.TLSSettings
	operation         testconfig.Operation
	discoveryVersions string
}

const (
	exportPathFocus = iota
	exportQueriesFocus
	exportHeadersFocus
	exportSaveFocus
	exportCancelFocus
)

func snapshotFromTestConfig(config testconfig.Config) inputSnapshot {
	snapshot := inputSnapshot{
		url: config.URL, trust: trustModeForPolicy(config.TrustPolicy),
		settings: config.TLS, operation: config.Operation,
		discoveryVersions: config.DiscoveryVersions,
		embeddedCAPEM:     append([]byte(nil), config.AdditionalCAPEM...),
	}
	snapshot.hasEmbeddedCA = len(snapshot.embeddedCAPEM) > 0
	return snapshot
}

func (m Model) inputSnapshot(offer operation.Offer) inputSnapshot {
	snapshot := inputSnapshot{
		url: m.input.Value(), offer: offer, trust: m.trust,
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
		Operation:     s.operation, URL: s.url, TrustPolicy: trustPolicy(s.trust),
		AdditionalCAPEM: append([]byte(nil), caPEM...), TLS: s.settings,
		DiscoveryVersions: s.discoveryVersions,
	}
}

func (s inputSnapshot) httpsRequest() (operation.HTTPSRequest, error) {
	allowLegacy, err := testconfig.ParseOptIn(s.settings.AllowLegacy)
	if err != nil {
		return operation.HTTPSRequest{}, err
	}
	allowInsecure, err := testconfig.ParseOptIn(s.settings.AllowInsecure)
	if err != nil {
		return operation.HTTPSRequest{}, err
	}
	disableHybrid, err := testconfig.ParseOptIn(s.settings.DisableHybrid)
	if err != nil {
		return operation.HTTPSRequest{}, err
	}
	request := operation.HTTPSRequest{
		URL: s.url, Trust: operation.TrustPolicy(trustPolicy(s.trust)),
		AdditionalCAPEM: append([]byte(nil), s.embeddedCAPEM...), Offer: s.offer,
		AllowLegacy: allowLegacy, AllowInsecureCiphers: allowInsecure, DisableHybrid: disableHybrid,
	}
	return request, operation.ValidateOffer(request.Offer)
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
	m.exportFocus = exportPathFocus
	m.exportHeaders, m.exportQueries = false, false
	m.exportMessage = ""
	m.scroll = 0
	return m, m.exportInput.Focus()
}

func (m Model) updateExport(key tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if key.Code == tea.KeyEscape || key.Mod&tea.ModCtrl != 0 && key.Code == 'g' {
		m.exporting = false
		if m.exportConfirm {
			m.exportMessage = "Export cancelled; existing file unchanged."
		} else {
			m.exportMessage = "Export cancelled."
		}
		return m, nil
	}
	if m.exportConfirm {
		switch key.Code {
		case 'y', 'Y':
			return m.saveReport(true)
		case 'n', 'N':
			m.exporting = false
			m.exportMessage = "Export cancelled; existing file unchanged."
		case tea.KeyTab, tea.KeyLeft, tea.KeyRight:
			if m.exportFocus == exportSaveFocus {
				m.exportFocus = exportCancelFocus
			} else {
				m.exportFocus = exportSaveFocus
			}
		case tea.KeyEnter, tea.KeySpace:
			if m.exportFocus == exportSaveFocus {
				return m.saveReport(true)
			}
			m.exporting = false
			m.exportMessage = "Export cancelled; existing file unchanged."
		}
		return m, nil
	}
	if key.Code == tea.KeyTab {
		delta := 1
		if key.Mod&tea.ModShift != 0 {
			delta = -1
		}
		m.exportFocus = (m.exportFocus + delta + 5) % 5
		if m.exportFocus == exportPathFocus {
			return m, m.exportInput.Focus()
		}
		m.exportInput.Blur()
		return m, nil
	}
	if m.exportFocus != exportPathFocus && key.Mod&tea.ModCtrl != 0 {
		switch key.Code {
		case 'b':
			m.exportHeaders = !m.exportHeaders
			return m, nil
		case 'q':
			m.exportQueries = !m.exportQueries
			return m, nil
		}
	}
	if key.Code == tea.KeyEnter || key.Code == tea.KeySpace && m.exportFocus != exportPathFocus {
		switch m.exportFocus {
		case exportQueriesFocus:
			m.exportQueries = !m.exportQueries
		case exportHeadersFocus:
			m.exportHeaders = !m.exportHeaders
		case exportPathFocus, exportSaveFocus:
			return m.saveReport(false)
		case exportCancelFocus:
			m.exporting = false
			m.exportMessage = "Export cancelled."
		}
		return m, nil
	}
	if m.exportFocus != exportPathFocus {
		return m, nil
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
		content, err = report.HTTPSOperation(m.reportConfig, *m.result, m.reportMetadata, options)
	} else {
		content, err = report.DiscoveryOperation(m.discoveryConfig, *m.discovery, m.reportMetadata, options)
	}
	if err == nil {
		err = report.Export(path, content, overwrite)
	}
	if errors.Is(err, os.ErrExist) && !overwrite {
		m.exportConfirm = true
		m.exportInput.Blur()
		m.exportFocus = exportCancelFocus
		m.exportMessage = "Destination exists. Confirm overwrite? (y/n)"
		return m, nil
	}
	if err != nil {
		m.exportConfirm = false
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			m.exportMessage = fmt.Sprintf("Export failed: %s: %v (check destination).", pathErr.Op, pathErr.Err)
		} else {
			m.exportMessage = fmt.Sprintf("Export failed: %v", err)
		}
		return m, nil
	}
	m.exporting = false
	m.exportMessage = fmt.Sprintf("Report exported to %q.", path)
	return m, nil
}

func (m Model) exportContent() string {
	return m.exportContentWithActions(false)
}

func (m Model) exportContentWithActions(boxed bool) string {
	var out strings.Builder
	out.WriteString("Export Markdown report\n")
	if m.exportConfirm {
		fmt.Fprintf(&out, "Destination exists. Confirm overwrite? (y/n)\n%s\n", m.exportInput.View())
		if boxed {
			writeControlButtonPair(&out, m.exportFocus == exportSaveFocus, "Overwrite",
				m.exportFocus == exportCancelFocus, "Cancel")
		} else {
			fmt.Fprintf(&out, "%s[ Overwrite ]    %s[ Cancel ]\n", exportMarker(m.exportFocus == exportSaveFocus), exportMarker(m.exportFocus == exportCancelFocus))
		}
		out.WriteString("Esc cancels; existing file remains unchanged.")
		return out.String()
	}
	fmt.Fprintf(&out, "%s%s\n", exportMarker(m.exportFocus == exportPathFocus), m.exportInput.View())
	fmt.Fprintf(&out, "%s[%s] Include full URL queries\n", exportMarker(m.exportFocus == exportQueriesFocus), exportCheck(m.exportQueries))
	fmt.Fprintf(&out, "%s[%s] Include response-header values\n", exportMarker(m.exportFocus == exportHeadersFocus), exportCheck(m.exportHeaders))
	if boxed {
		writeControlButtonPair(&out, m.exportFocus == exportSaveFocus, "Export",
			m.exportFocus == exportCancelFocus, "Cancel")
	} else {
		fmt.Fprintf(&out, "%s[ Export ]    %s[ Cancel ]\n", exportMarker(m.exportFocus == exportSaveFocus), exportMarker(m.exportFocus == exportCancelFocus))
	}
	out.WriteString("WARNING: Full headers may contain URL queries and other sensitive data.\n")
	out.WriteString("WARNING: certificate and test details may still contain sensitive data.\n")
	out.WriteString("Bodies omitted. Tab: focus; Space: select; Esc: cancel.\n")
	if m.exportMessage != "" {
		fmt.Fprintf(&out, "%s\n", m.exportMessage)
	}
	return out.String()
}

func exportMarker(focused bool) string {
	if focused {
		return "› "
	}
	return "  "
}

func exportCheck(checked bool) string {
	if checked {
		return "x"
	}
	return " "
}
