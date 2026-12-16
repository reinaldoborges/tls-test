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
)

type inputSnapshot struct {
	url           string
	tls           httpscheck.TLSOptions
	trust         trustMode
	caPath        string
	hasEmbeddedCA bool
}

func (m Model) inputSnapshot(options httpscheck.TLSOptions) inputSnapshot {
	return inputSnapshot{
		url: m.input.Value(), tls: options, trust: m.trust,
		caPath: m.caInput.Value(), hasEmbeddedCA: m.hasEmbeddedCA,
	}
}

func (s inputSnapshot) httpsConfig() httpscheck.Config {
	return httpscheck.Config{
		URL:                  s.url,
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
	fmt.Fprintf(&out, "\nCtrl+B: full response headers: %t\nCtrl+Q: original URL queries: %t\n", m.exportHeaders, m.exportQueries)
	out.WriteString("WARNING: Full headers may contain URL queries and other sensitive data.\n")
	out.WriteString("Enter exports; Ctrl+G cancels. Options reset for every export.\n")
	return out.String()
}
