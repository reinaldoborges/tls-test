package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

// Service runs an HTTPS test for the TUI.
type Service interface {
	Run(context.Context, httpscheck.Config) httpscheck.Result
}

// Model is the state of the TLS test terminal interface.
type Model struct {
	service                     Service
	input                       textinput.Model
	caInput                     textinput.Model
	trust                       trustMode
	backend                     httpscheck.Backend
	tlsInputs                   []textinput.Model
	versionMode                 string
	versionSelections           string
	versionInitialized          bool
	versionSnapshot             bool
	cipherMode                  string
	cipherInitialized           bool
	tls13CipherSuiteMode        string
	tls13CipherSuites           string
	tls13CipherSuiteInitialized bool
	tls13CipherSuiteSnapshot    bool
	focused                     int
	catalog                     bool
	catalogPage                 int
	width                       int
	height                      int
	scroll                      int
	result                      *httpscheck.Result
	discovery                   *httpscheck.DiscoveryResult
	cancelDiscovery             context.CancelFunc
	running                     bool
	focusCmd                    tea.Cmd
	reportConfig                httpscheck.Config
	discoveryConfig             httpscheck.DiscoveryConfig
	exportInput                 textinput.Model
	exporting                   bool
	exportConfirm               bool
	exportFocus                 int
	exportHeaders               bool
	exportQueries               bool
	exportMessage               string
	persistence                 persistencePrompt
	configOperation             testconfig.Operation
	embeddedCAPEM               []byte
	hasEmbeddedCA               bool
	caSource                    string
	caStatus                    string
	signatureMode               string
	signatureSelections         string
	signatureInitialized        bool
	groupMode                   string
	groupSelections             string
}

type resultMsg httpscheck.Result

// NewModel creates a TUI model backed by service.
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
	model := Model{
		service: service, input: input, caInput: caInput, tlsInputs: newTLSInputs(),
		focusCmd: focusCmd, persistence: newPersistencePrompt(), configOperation: testconfig.HTTPSOperation, backend: httpscheck.BackendGo,
	}
	model.persistence.baseline = model.formSnapshot()
	return model
}

// Init returns the command that focuses the initial input.
func (m Model) Init() tea.Cmd {
	return m.focusCmd
}

// Update handles messages and updates the TUI state.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch message := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = message.Width, message.Height
		return m, nil
	case resultMsg:
		result := httpscheck.Result(message)
		m.result = &result
		m.running = false
		return m, nil
	case discoveryMsg:
		result := httpscheck.DiscoveryResult(message)
		m.discovery = &result
		m.running = false
		m.cancelDiscovery = nil
		return m, nil
	case tea.PasteMsg:
		if m.exporting {
			if m.exportConfirm || m.exportFocus != exportPathFocus {
				return m, nil
			}
			var command tea.Cmd
			m.exportInput, command = m.exportInput.Update(message)
			return m, command
		}
		if m.persistence.mode == persistenceSavePath || m.persistence.mode == persistenceLoadPath {
			var command tea.Cmd
			m.persistence.path, command = m.persistence.path.Update(message)
			return m, command
		}
		if m.persistence.mode != persistenceInactive || m.running {
			return m, nil
		}
		return m.updateInput(message)
	case tea.KeyPressMsg:
		if m.persistence.mode != persistenceInactive {
			return m.updatePersistence(message)
		}
		if message.Code == 'c' && message.Mod&tea.ModCtrl != 0 {
			return m, tea.Quit
		}
		if m.exporting {
			return m.updateExport(message)
		}
		if message.Mod&tea.ModCtrl != 0 && (message.Code == 'd' || message.Code == 'u') {
			m.scrollByPage(message.Code == 'd')
			return m, nil
		}
		if m.running {
			if message.Code == 'x' && message.Mod&tea.ModCtrl != 0 && m.cancelDiscovery != nil {
				m.cancelDiscovery()
			}
			return m, nil
		}
		if message.Code == 'e' && message.Mod&tea.ModCtrl != 0 {
			return m.startExport()
		}
		if message.Code == 'o' && message.Mod&tea.ModCtrl != 0 {
			return m, m.beginPersistence(persistenceSavePath)
		}
		if message.Code == 'r' && message.Mod&tea.ModCtrl != 0 {
			return m, m.beginPersistence(persistenceLoadPath)
		}
		if message.Code == 'p' && message.Mod&tea.ModCtrl != 0 {
			if m.configOperation == testconfig.HTTPSOperation {
				m.configOperation = testconfig.DiscoveryOperation
			} else {
				m.configOperation = testconfig.HTTPSOperation
			}
			return m, nil
		}
		if message.Code == 'b' && message.Mod&tea.ModCtrl != 0 {
			m.toggleBackend()
			return m, nil
		}
		if message.Code == 't' && message.Mod&tea.ModCtrl != 0 {
			m.scroll = 0
			m.trust = (m.trust + 1) % trustModeCount
			if !m.trust.usesCA() && m.focused == len(m.tlsInputs)+1 {
				m.caInput.Blur()
				m.focused = 0
				return m, m.input.Focus()
			}
			return m, nil
		}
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
			options, err := m.tlsOptions()
			snapshot := m.inputSnapshot(options)
			config := snapshot.httpsConfig()
			m.reportConfig = config
			if err != nil {
				m.result = &httpscheck.Result{Backend: config.Backend, TLS: httpscheck.TLSResult{Status: httpscheck.StatusNotAttempted}, Verification: httpscheck.VerificationResult{Status: httpscheck.StatusNotAttempted}, HTTP: httpscheck.HTTPResult{Status: httpscheck.StatusNotAttempted}, Failure: &httpscheck.Failure{Stage: httpscheck.StageInput, Message: err.Error()}}
				m.discovery = nil
				return m, nil
			}
			m.running = true
			m.result = nil
			m.discovery = nil
			m.scroll = 0
			if m.trust == trustUnverified {
				m.trust = trustSystem
			}
			return m, runTestWithCAPEM(m.service, snapshot, m.embeddedCAPEM)
		case tea.KeyTab:
			if m.focused == 0 {
				m.input.Blur()
			} else if m.focused == len(m.tlsInputs)+1 {
				m.caInput.Blur()
			} else {
				m.tlsInputs[m.focused-1].Blur()
			}
			if m.focused == 0 && m.trust.usesCA() {
				m.focused = len(m.tlsInputs) + 1
				return m, m.caInput.Focus()
			}
			if m.focused == len(m.tlsInputs)+1 {
				m.focused = 1
			} else {
				m.focused = (m.focused + 1) % (len(m.tlsInputs) + 1)
			}
			if m.focused == 0 {
				return m, m.input.Focus()
			}
			return m, m.tlsInputs[m.focused-1].Focus()
		default:
			return m.updateInput(message)
		}
	}
	if m.persistence.mode != persistenceInactive || m.running {
		return m, nil
	}
	return m.updateInput(msg)
}

func (m Model) updateInput(msg tea.Msg) (tea.Model, tea.Cmd) {
	var command tea.Cmd
	if m.focused == 0 {
		m.input, command = m.input.Update(msg)
	} else if m.focused == len(m.tlsInputs)+1 {
		m.caInput, command = m.caInput.Update(msg)
	} else {
		m.tlsInputs[m.focused-1], command = m.tlsInputs[m.focused-1].Update(msg)
	}
	return m, command
}

// View renders the current TUI state.
func (m Model) View() tea.View {
	return tea.NewView(m.visibleContent())
}

func (m Model) content() string {
	if m.exporting {
		return m.exportContent()
	}
	var content strings.Builder
	content.WriteString("Safe HTTPS test\n\n")
	if m.exportMessage != "" {
		fmt.Fprintf(&content, "%s\n\n", m.exportMessage)
	}
	content.WriteString(m.input.View())
	fmt.Fprintf(&content, "\nTrust: %s (Ctrl+T to change)\n", m.trust)
	fmt.Fprintf(&content, "Backend: %s (Ctrl+B to change)\n", httpscheck.SelectedBackend(m.backend))
	if m.backend == httpscheck.BackendOpenSSL {
		if httpscheck.ValidateBackend(m.backend) != nil {
			content.WriteString("OpenSSL is unavailable; select Go to run a test.\n")
		} else {
			content.WriteString("OpenSSL supports default offers and configured trust; HTTPS supports HTTP/1.1 and HTTP/2.\n")
		}
	}
	fmt.Fprintf(&content, "Saved configuration operation: %s (Ctrl+P to switch)\n", m.configOperation)
	if m.trust.usesCA() {
		content.WriteString(m.caInput.View())
		content.WriteString("\n")
	}
	if m.trust == trustUnverified {
		content.WriteString("WARNING: certificate and hostname verification are disabled for the next test; the connection will be unverified.\n")
	}
	content.WriteByte('\n')
	writeTLSControls(&content, m.tlsInputs, m.catalog, m.catalogPage)
	content.WriteString("\nPress Tab to change fields; Enter to run one HTTPS GET. Redirects are not followed. Press Ctrl+C to quit.\n")
	content.WriteString("Server capability discovery is available from Configuration using its focused Start action; Ctrl+X cancels it.\n")
	content.WriteString("Ctrl+E exports the most recent result as a Markdown report.\n")
	content.WriteString("Ctrl+O saves a configuration; Ctrl+R loads one into editable inputs without a request.\n")
	fmt.Fprintf(&content, "Discovery limits: %d attempts, %s total, %s per attempt. Go cannot enforce explicit TLS 1.3 suites; unsupported combinations are retained as local limits.\n",
		httpscheck.DiscoveryMaxAttempts, httpscheck.DiscoveryMaxDuration, httpscheck.DiscoveryAttemptTimeout)
	if m.running {
		if m.cancelDiscovery != nil {
			content.WriteString("\nRunning discovery… Ctrl+X cancels.\n")
		} else {
			content.WriteString("\nRunning one HTTPS test…\n")
		}
	}
	if m.result != nil {
		content.WriteString("\n")
		writeResult(&content, *m.result)
	}
	if m.discovery != nil {
		writeDiscovery(&content, *m.discovery)
	}
	content.WriteString(m.persistenceView())
	return content.String()
}

func writeResult(content *strings.Builder, result httpscheck.Result) {
	for _, warning := range result.Warnings {
		fmt.Fprintln(content, warning)
	}
	fmt.Fprintf(content, "Backend: %s\nTLS: %s", httpscheck.SelectedBackend(result.Backend), result.TLS.Status)
	content.WriteByte('\n')
	fmt.Fprintf(content, "TLS version: %s\n", observedReportValueOrLegacy(result.TLS.VersionObservation, result.TLS.Version))
	fmt.Fprintf(content, "Cipher suite: %s\n", observedReportValueOrLegacy(result.TLS.CipherSuiteObservation, result.TLS.CipherSuite))
	writeCipherAndGroupDetails(content, result.TLS, "")
	fmt.Fprintf(content, "Key exchange group: %s\n", observedReportValue(result.TLS.NegotiatedGroup))
	fmt.Fprintf(content, "Key exchange classification: %s\n", exchangeReportValue(result.TLS, result.TLS.ExchangeClass))
	fmt.Fprintf(content, "Key exchange components: %s\n", exchangeReportValue(result.TLS, strings.Join(result.TLS.ExchangeComponents, ", ")))
	content.WriteString("ML-KEM numbers denote parameter sets, not security bits; exchange is separate from authentication.\n")
	fmt.Fprintf(content, "TLS handshake signature scheme: %s\n", observedReportValue(result.TLS.HandshakeSignature))
	fmt.Fprintf(content, "ALPN: %s\n", observedReportValueOrLegacy(result.TLS.ALPNObservation, result.TLS.ALPN))
	fmt.Fprintf(content, "Session resumption: %s\n", observedReportValue(result.TLS.Resumption))
	fmt.Fprintf(content, "Certificate verification: %s\n", result.Verification.Status)
	if result.Verification.Reason != "" {
		fmt.Fprintf(content, "Verification reason: %s\n", result.Verification.Reason)
	}
	if result.Verification.Status == httpscheck.StatusUnverified {
		content.WriteString("WARNING: certificate and hostname verification were disabled; this connection is unverified.\n")
	}
	if result.TLS.RevocationChecked {
		content.WriteString("Certificate revocation: checked\n")
	} else {
		content.WriteString("Certificate revocation: not checked\n")
	}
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
	writeTLSCertificateDetails(content, result.TLS, "")
}

func writeTLSCertificateDetails(content *strings.Builder, result httpscheck.TLSResult, indent string) {
	detailIndent := indent + "  "
	if len(result.PeerCertificates) == 0 {
		fmt.Fprintf(content, "%sPeer certificates: %s\n", indent, observedReportValue(result.PeerCertificatesObservation))
	} else {
		fmt.Fprintf(content, "%sPeer certificates: %d\n", indent, len(result.PeerCertificates))
		for _, cert := range result.PeerCertificates {
			writeCertificateDetails(content, cert, detailIndent)
		}
	}
	if len(result.VerifiedChains) == 0 {
		fmt.Fprintf(content, "%sVerified chains: %s\n", indent, observedReportValue(result.VerifiedChainsObservation))
		return
	}
	fmt.Fprintf(content, "%sVerified chains: %d\n", indent, len(result.VerifiedChains))
	for chainIndex, chain := range result.VerifiedChains {
		fmt.Fprintf(content, "%sChain %d:\n", detailIndent, chainIndex+1)
		for _, cert := range chain {
			writeCertificateDetails(content, cert, indent+"    ")
		}
	}
}

func writeCertificateDetails(content *strings.Builder, cert httpscheck.CertificateInfo, indent string) {
	fmt.Fprintf(content, "%sSubject: %s\n", indent, cert.Subject)
	fmt.Fprintf(content, "%sIssuer: %s\n", indent, cert.Issuer)
	fmt.Fprintf(content, "%sCertificate public key: %s; certificate issuer signature: %s\n", indent, availableOrUnavailable(cert.PublicKey), availableOrUnavailable(cert.Signature))
	fmt.Fprintf(content, "%sValid: %s through %s\n", indent, cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339))
	if len(cert.DNSNames) > 0 {
		fmt.Fprintf(content, "%sDNS names: %s\n", indent, strings.Join(cert.DNSNames, ", "))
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
