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
	service     Service
	input       textinput.Model
	tlsInputs   []textinput.Model
	focused     int
	catalog     bool
	catalogPage int
	result      *httpscheck.Result
	running     bool
	focusCmd    tea.Cmd
}

type resultMsg httpscheck.Result

func NewModel(service Service) Model {
	input := textinput.New()
	input.Prompt = "HTTPS URL: "
	input.Placeholder = "https://example.test/"
	input.SetWidth(72)
	focusCmd := input.Focus()
	return Model{service: service, input: input, tlsInputs: newTLSInputs(), focusCmd: focusCmd}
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
		if message.Mod&tea.ModCtrl != 0 {
			switch message.Code {
			case 'l':
				m.catalog = !m.catalog
				return m, nil
			case 'n':
				if m.catalog {
					m.catalogPage++
					return m, nil
				}
			}
		}
		switch message.Code {
		case tea.KeyEnter:
			if m.running {
				return m, nil
			}
			options, err := parseTLSInputs(m.tlsInputs)
			if err != nil {
				m.result = &httpscheck.Result{Failure: &httpscheck.Failure{Stage: httpscheck.StageInput, Message: err.Error()}}
				return m, nil
			}
			m.running = true
			m.result = nil
			return m, runTest(m.service, m.input.Value(), options)
		case tea.KeyTab:
			if m.focused == 0 {
				m.input.Blur()
			} else {
				m.tlsInputs[m.focused-1].Blur()
			}
			m.focused = (m.focused + 1) % (len(m.tlsInputs) + 1)
			if m.focused == 0 {
				return m, m.input.Focus()
			}
			return m, m.tlsInputs[m.focused-1].Focus()
		case 'c':
			if message.Mod&tea.ModCtrl != 0 {
				return m, tea.Quit
			}
			return m.updateInput(message)
		default:
			return m.updateInput(message)
		}
	}
	return m.updateInput(msg)
}

func (m Model) updateInput(msg tea.Msg) (tea.Model, tea.Cmd) {
	var command tea.Cmd
	if m.focused == 0 {
		m.input, command = m.input.Update(msg)
	} else {
		m.tlsInputs[m.focused-1], command = m.tlsInputs[m.focused-1].Update(msg)
	}
	return m, command
}

func (m Model) View() tea.View {
	var content strings.Builder
	content.WriteString("Safe HTTPS test\n\n")
	content.WriteString(m.input.View())
	content.WriteByte('\n')
	writeTLSControls(&content, m.tlsInputs, m.catalog, m.catalogPage)
	content.WriteString("\nPress Tab to change fields; Enter to run one HTTPS GET. Redirects are not followed. Press Ctrl+C to quit.\n")
	if m.running {
		content.WriteString("\nRunning one HTTPS test…\n")
	}
	if m.result != nil {
		content.WriteString("\n")
		writeResult(&content, *m.result)
	}
	return tea.NewView(content.String())
}

func runTest(service Service, rawURL string, options httpscheck.TLSOptions) tea.Cmd {
	return func() tea.Msg {
		return resultMsg(service.Run(context.Background(), httpscheck.Config{URL: rawURL, TLS: options}))
	}
}

func writeResult(content *strings.Builder, result httpscheck.Result) {
	for _, warning := range result.Warnings {
		fmt.Fprintln(content, warning)
	}
	fmt.Fprintf(content, "TLS: %s", result.TLS.Status)
	content.WriteByte('\n')
	fmt.Fprintf(content, "TLS version: %s\n", availableOrUnavailable(result.TLS.Version))
	fmt.Fprintf(content, "Cipher suite: %s\n", availableOrUnavailable(result.TLS.CipherSuite))
	if result.TLS.NegotiatedGroup.Available {
		fmt.Fprintf(content, "Negotiated group: %s\n", result.TLS.NegotiatedGroup.Value)
	} else if result.TLS.NegotiatedGroup.Reason != "" {
		fmt.Fprintf(content, "Negotiated group: unavailable (%s)\n", result.TLS.NegotiatedGroup.Reason)
	}
	fmt.Fprintf(content, "Key exchange classification: %s\n", availableOrUnavailable(result.TLS.ExchangeClass))
	fmt.Fprintf(content, "Key exchange components: %s\n", availableOrUnavailable(strings.Join(result.TLS.ExchangeComponents, ", ")))
	content.WriteString("ML-KEM numbers denote parameter sets, not security bits; exchange is separate from authentication.\n")
	if result.TLS.HandshakeSignature.Available {
		fmt.Fprintf(content, "TLS handshake signature scheme: %s\n", result.TLS.HandshakeSignature.Value)
	} else {
		fmt.Fprintf(content, "TLS handshake signature scheme: unavailable (%s)\n", result.TLS.HandshakeSignature.Reason)
	}
	fmt.Fprintf(content, "ALPN: %s\n", availableOrNone(result.TLS.ALPN))
	fmt.Fprintf(content, "Certificate verification: %s\n", result.Verification.Status)
	content.WriteString("Certificate revocation: not checked\n")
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
			fmt.Fprintf(content, "  Certificate public key: %s; certificate signature: %s\n", cert.PublicKey, cert.Signature)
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
