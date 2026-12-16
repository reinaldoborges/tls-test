package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

type Service interface {
	Run(context.Context, httpscheck.Config) httpscheck.Result
}

type Model struct {
	service  Service
	input    textinput.Model
	caInput  textinput.Model
	trust    trustMode
	caFocus  bool
	result   *httpscheck.Result
	running  bool
	focusCmd tea.Cmd
}

type resultMsg httpscheck.Result

func NewModel(service Service) Model {
	input := textinput.New()
	input.Prompt = "HTTPS URL: "
	input.Placeholder = "https://example.test/"
	input.SetWidth(72)
	focusCmd := input.Focus()
	caInput := textinput.New()
	caInput.Prompt = "CA PEM file: "
	caInput.Placeholder = "path/to/ca.pem"
	caInput.SetWidth(72)
	return Model{service: service, input: input, caInput: caInput, focusCmd: focusCmd}
}

func (m Model) Init() tea.Cmd {
	return m.focusCmd
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch message := msg.(type) {
	case resultMsg:
		result := httpscheck.Result(message)
		m.result = &result
		m.running = false
		return m, nil
	case tea.KeyPressMsg:
		if message.Code == 'c' && message.Mod&tea.ModCtrl != 0 {
			return m, tea.Quit
		}
		if m.running {
			return m, nil
		}
		if message.Code == 't' && message.Mod&tea.ModCtrl != 0 {
			m.trust = (m.trust + 1) % trustModeCount
			if !m.trust.usesCA() && m.caFocus {
				m.caInput.Blur()
				m.caFocus = false
				return m, m.input.Focus()
			}
			return m, nil
		}
		if message.Code == tea.KeyTab && m.trust.usesCA() {
			m.caFocus = !m.caFocus
			if m.caFocus {
				m.input.Blur()
				return m, m.caInput.Focus()
			}
			m.caInput.Blur()
			return m, m.input.Focus()
		}
		switch message.Code {
		case tea.KeyEnter:
			m.running = true
			m.result = nil
			mode := m.trust
			if mode == trustUnverified {
				m.trust = trustSystem
			}
			return m, runTest(m.service, m.input.Value(), mode, m.caInput.Value())
		default:
			var command tea.Cmd
			if m.caFocus {
				m.caInput, command = m.caInput.Update(message)
			} else {
				m.input, command = m.input.Update(message)
			}
			return m, command
		}
	}
	var command tea.Cmd
	m.input, command = m.input.Update(msg)
	return m, command
}

func (m Model) View() tea.View {
	var content strings.Builder
	content.WriteString("Safe HTTPS test\n\n")
	content.WriteString(m.input.View())
	fmt.Fprintf(&content, "\nTrust: %s (Ctrl+T to change)\n", m.trust)
	if m.trust.usesCA() {
		content.WriteString(m.caInput.View())
		content.WriteString("\nTab switches between URL and CA file.\n")
	}
	if m.trust == trustUnverified {
		content.WriteString("WARNING: certificate and hostname verification are disabled for the next test; the connection will be unverified.\n")
	}
	content.WriteString("\n\nPress Enter to run one HTTPS GET. Redirects are not followed. Press Ctrl+C to quit.\n")
	if m.running {
		content.WriteString("\nRunning one HTTPS test…\n")
	}
	if m.result != nil {
		content.WriteString("\n")
		writeResult(&content, *m.result)
	}
	return tea.NewView(content.String())
}

func writeResult(content *strings.Builder, result httpscheck.Result) {
	fmt.Fprintf(content, "TLS: %s", result.TLS.Status)
	content.WriteByte('\n')
	fmt.Fprintf(content, "TLS version: %s\n", availableOrUnavailable(result.TLS.Version))
	fmt.Fprintf(content, "Cipher suite: %s\n", availableOrUnavailable(result.TLS.CipherSuite))
	if result.TLS.NegotiatedGroup.Available {
		fmt.Fprintf(content, "Negotiated group: %s\n", result.TLS.NegotiatedGroup.Value)
	} else if result.TLS.NegotiatedGroup.Reason != "" {
		fmt.Fprintf(content, "Negotiated group: unavailable (%s)\n", result.TLS.NegotiatedGroup.Reason)
	}
	fmt.Fprintf(content, "ALPN: %s\n", availableOrNone(result.TLS.ALPN))
	fmt.Fprintf(content, "Certificate verification: %s\n", result.Verification.Status)
	if result.Verification.Status == httpscheck.StatusUnverified {
		content.WriteString("WARNING: certificate and hostname verification were disabled; this connection is unverified.\n")
	}
	content.WriteString("Certificate revocation: not checked\n")
	content.WriteString("TLS handshake signature scheme: unavailable\n")
	fmt.Fprintf(content, "HTTP: %s", result.HTTP.Status)
	if result.HTTP.StatusCode != 0 {
		fmt.Fprintf(content, " (%d)", result.HTTP.StatusCode)
	}
	content.WriteByte('\n')
	for name, values := range result.HTTP.Headers {
		for _, value := range values {
			fmt.Fprintf(content, "%s: %s\n", name, value)
		}
	}
	if len(result.HTTP.Body) > 0 {
		fmt.Fprintf(content, "\nResponse body (%d bytes", len(result.HTTP.Body))
		if result.HTTP.BodyTruncated {
			content.WriteString(", truncated")
		}
		content.WriteString("):\n")
		content.Write(result.HTTP.Body)
		if result.HTTP.Body[len(result.HTTP.Body)-1] != '\n' {
			content.WriteByte('\n')
		}
	}
	if result.Failure != nil {
		fmt.Fprintf(content, "Failure at %s stage: %s\n", result.Failure.Stage, result.Failure.Message)
	}
	if len(result.TLS.PeerCertificates) == 0 {
		content.WriteString("Peer certificates: unavailable\n")
	} else {
		fmt.Fprintf(content, "Peer certificates: %d\n", len(result.TLS.PeerCertificates))
		for _, cert := range result.TLS.PeerCertificates {
			fmt.Fprintf(content, "  Subject: %s\n", cert.Subject)
			fmt.Fprintf(content, "  Issuer: %s\n", cert.Issuer)
			fmt.Fprintf(content, "  Public key: %s; signature: %s\n", cert.PublicKey, cert.Signature)
			fmt.Fprintf(content, "  Valid: %s through %s\n", cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339))
			if len(cert.DNSNames) > 0 {
				fmt.Fprintf(content, "  DNS names: %s\n", strings.Join(cert.DNSNames, ", "))
			}
		}
	}
	if len(result.TLS.VerifiedChains) == 0 {
		content.WriteString("Verified chains: unavailable\n")
		return
	}
	fmt.Fprintf(content, "Verified chains: %d\n", len(result.TLS.VerifiedChains))
	for chainIndex, chain := range result.TLS.VerifiedChains {
		fmt.Fprintf(content, "  Chain %d:\n", chainIndex+1)
		for _, cert := range chain {
			fmt.Fprintf(content, "    %s\n", cert.Subject)
		}
	}
}

func availableOrNone(value string) string {
	if value == "" {
		return "not negotiated"
	}
	return value
}

func availableOrUnavailable(value string) string {
	if value == "" {
		return "unavailable"
	}
	return value
}
