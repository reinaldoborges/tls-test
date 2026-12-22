package tui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

type reportSection struct {
	title, body string
}

func (m ControlPaneModel) reportSections() []reportSection {
	if m.discovery != nil {
		result := *m.discovery
		observations := result.Observations
		result.Observations = nil
		var overview strings.Builder
		writeDiscovery(&overview, result)
		sections := []reportSection{{"Discovery", overview.String()}}
		for i, observation := range observations {
			var body strings.Builder
			single := result
			single.Warnings, single.Stopped = nil, ""
			single.UnattemptedCombinations = nil
			single.Observations = []httpscheck.DiscoveryObservation{observation}
			writeDiscovery(&body, single)
			detail := body.String()
			if start := strings.Index(detail, "Outcome: "); start >= 0 {
				detail = detail[start:]
			}
			sections = append(sections, reportSection{fmt.Sprintf("Attempt %d: %s", i+1, observation.Outcome), detail})
		}
		return sections
	}
	if m.result == nil {
		return nil
	}
	result := *m.result
	var tlsBody, certificate, httpBody strings.Builder
	for _, warning := range result.Warnings {
		fmt.Fprintf(&tlsBody, "WARNING: %s\n", warning)
	}
	fmt.Fprintf(&tlsBody, "Requested TLS: %s; TLS 1.0–1.2 ciphers: %s; TLS 1.3 ciphers: %s\nRequested groups: %s; hybrid disabled: %t\n",
		requestedTLSVersions(m.requestedConfig.TLS),
		requestedCipherSuites(m.requestedConfig.TLS.CipherSuites),
		requestedTLS13CipherSuites(m.requestedConfig.TLS.TLS13CipherSuites),
		requestedGroups(m.requestedConfig.TLS.Groups), m.requestedConfig.TLS.DisableHybrid)
	fmt.Fprintf(&tlsBody, "Legacy TLS opted in: %t; insecure cipher suites opted in: %t\n",
		m.requestedConfig.TLS.AllowLegacy, m.requestedConfig.TLS.AllowInsecureCiphers)
	fmt.Fprintf(&tlsBody, "Selected backend: %s\nTLS: %s\nTLS version: %s\nCipher suite: %s\n",
		httpscheck.SelectedBackend(m.requestedConfig.Backend), reportValue(string(result.TLS.Status)),
		observedReportValueOrLegacy(result.TLS.VersionObservation, result.TLS.Version),
		observedReportValueOrLegacy(result.TLS.CipherSuiteObservation, result.TLS.CipherSuite))
	group := result.TLS.NegotiatedGroup
	writeCipherAndGroupDetails(&tlsBody, result.TLS, "")
	fmt.Fprintf(&tlsBody, "Key exchange group: %s\n", observedReportValue(group))
	fmt.Fprintf(&tlsBody, "Key exchange classification: %s\nKey exchange components: %s\n",
		exchangeReportValue(result.TLS, result.TLS.ExchangeClass), exchangeReportValue(result.TLS, strings.Join(result.TLS.ExchangeComponents, ", ")))
	tlsBody.WriteString("ML-KEM numbers denote parameter sets, not security bits; exchange is separate from authentication.\n")
	fmt.Fprintf(&tlsBody, "TLS handshake signature scheme: %s\nALPN: %s\nSession resumption: %s\n",
		observedReportValue(result.TLS.HandshakeSignature),
		observedReportValueOrLegacy(result.TLS.ALPNObservation, result.TLS.ALPN),
		observedReportValue(result.TLS.Resumption))
	if result.Failure != nil {
		fmt.Fprintf(&tlsBody, "Failure stage: %s\n", result.Failure.Stage)
	}
	fmt.Fprintf(&certificate, "Trust policy: %s\nCertificate verification: %s\n", trustForConfig(m.requestedConfig), reportValue(string(result.Verification.Status)))
	if result.Verification.Reason != "" {
		fmt.Fprintf(&certificate, "Verification reason: %s\n", result.Verification.Reason)
	}
	if result.Verification.Status == httpscheck.StatusUnverified {
		certificate.WriteString("WARNING: certificate and hostname verification were disabled; this connection is unverified.\n")
	}
	if result.Failure != nil && result.Failure.Stage == httpscheck.StageVerification {
		fmt.Fprintf(&certificate, "Verification failure: %s\n", result.Failure.Message)
	}
	if result.TLS.RevocationChecked {
		certificate.WriteString("Certificate revocation: checked\n")
	} else {
		certificate.WriteString("Certificate revocation: not checked\n")
	}
	writeTLSCertificateDetails(&certificate, result.TLS, "")
	fmt.Fprintf(&httpBody, "HTTP: %s", reportValue(string(result.HTTP.Status)))
	if result.HTTP.StatusCode != 0 {
		fmt.Fprintf(&httpBody, " (%d)", result.HTTP.StatusCode)
	}
	httpBody.WriteByte('\n')
	for name, values := range result.HTTP.Headers {
		for _, value := range values {
			fmt.Fprintf(&httpBody, "%s: %s\n", name, value)
		}
	}
	if len(result.HTTP.Body) > 0 {
		fmt.Fprintf(&httpBody, "Response body (%d bytes", len(result.HTTP.Body))
		if result.HTTP.BodyTruncated {
			httpBody.WriteString(", truncated")
		}
		fmt.Fprintf(&httpBody, "):\n%s\n", result.HTTP.Body)
	}
	httpBody.WriteString("Redirects are reported without following them; response content is bounded to 64 KiB.")
	return []reportSection{{"TLS", tlsBody.String()}, {"Certificate / verification", certificate.String()}, {"HTTP", httpBody.String()}}
}

func writeCipherAndGroupDetails(out *strings.Builder, result httpscheck.TLSResult, indent string) {
	fmt.Fprintf(out, "%sCipher algorithm: %s\n%sCipher key length: %s\n%sCipher mode: %s\n%sSuite hash: %s\n%sGroup details: %s\n",
		indent, observedReportValue(result.CipherAlgorithm),
		indent, observedReportValue(result.CipherKeyLength),
		indent, observedReportValue(result.CipherMode),
		indent, observedReportValue(result.SuiteHash),
		indent, observedReportValue(result.GroupDetails))
}

func exchangeReportValue(result httpscheck.TLSResult, value string) string {
	observation := result.NegotiatedGroup
	if value == "" {
		if observation.State == httpscheck.ObservationNegotiated || observation.State == httpscheck.ObservationObserved {
			return "unavailable"
		}
		return observedReportValue(observation)
	}
	if result.ExchangeClass == "RSA key exchange" {
		observation = result.CipherSuiteObservation
	}
	observation.Value, observation.Available = value, true
	return observedReportValue(observation)
}

func observedReportValue(value httpscheck.ObservedValue) string {
	switch value.State {
	case httpscheck.ObservationNegotiated:
		if value.Value == "" {
			return "not negotiated"
		}
		return value.Value
	case httpscheck.ObservationObserved:
		return fmt.Sprintf("observed, not confirmed negotiated: %s", value.Value)
	case httpscheck.ObservationNotNegotiated:
		return "not negotiated"
	case httpscheck.ObservationUnavailable:
		if value.Reason != "" {
			return "unavailable (" + value.Reason + ")"
		}
		return "unavailable"
	case httpscheck.ObservationInapplicable:
		if value.Reason != "" {
			return "inapplicable (" + value.Reason + ")"
		}
		return "inapplicable"
	case httpscheck.ObservationUnobserved:
		if value.Reason != "" {
			return "not yet observed (" + value.Reason + ")"
		}
		return "not yet observed"
	}
	if value.Available {
		return value.Value
	}
	if value.Reason != "" {
		return "unavailable (" + value.Reason + ")"
	}
	return "unavailable"
}

func observedReportValueOrLegacy(observation httpscheck.ObservedValue, legacy string) string {
	if observation.State == "" {
		if legacy != "" {
			return legacy
		}
		return "unavailable"
	}
	return observedReportValue(observation)
}

func (m ControlPaneModel) writeReportSections(out *strings.Builder) {
	if m.reportSearching {
		fmt.Fprintf(out, "\nSearch: %s_ (Enter finds; Esc cancels)\n", m.reportQuery)
	} else if m.reportSearchMessage != "" {
		fmt.Fprintf(out, "\n%s\n", m.reportSearchMessage)
	}
	for i, section := range m.reportSections() {
		marker := "  "
		if i == m.reportSection && !m.reportExportFocused {
			marker = "› "
		}
		state := "[-]"
		if m.reportCollapsed[section.title] {
			state = "[+]"
		}
		fmt.Fprintf(out, "\n%s%s %s\n", marker, state, section.title)
		if !m.reportCollapsed[section.title] {
			out.WriteString(section.body)
		}
	}
}

func (m *ControlPaneModel) resetReportNavigation() {
	m.reportSection = 0
	m.reportCollapsed = nil
	m.reportSearching = false
	m.reportQuery = ""
	m.reportSearchMessage = ""
}

func (m *ControlPaneModel) updateReportNavigation(key tea.KeyPressMsg) bool {
	sections := m.reportSections()
	if len(sections) == 0 {
		return false
	}
	switch key.Code {
	case '/':
		m.reportSearching = true
		m.reportQuery = ""
		m.reportSearchMessage = ""
	case 'n':
		m.findReportMatch(true)
	case tea.KeyLeft, tea.KeyRight:
		delta := 1
		if key.Code == tea.KeyLeft {
			delta = -1
		}
		m.reportSection = (m.reportSection + delta + len(sections)) % len(sections)
		m.scrollToReportText(sections[m.reportSection].title, "")
	case ' ', tea.KeyEnter:
		if m.reportCollapsed == nil {
			m.reportCollapsed = make(map[string]bool)
		}
		title := sections[m.reportSection].title
		m.reportCollapsed[title] = !m.reportCollapsed[title]
		m.scrollToReportText(title, "")
	default:
		return false
	}
	return true
}

func (m ControlPaneModel) updateReportSearch(key tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch key.Code {
	case tea.KeyEscape:
		m.reportSearching = false
		m.reportSearchMessage = "Search cancelled."
	case tea.KeyEnter:
		m.reportSearching = false
		m.findReportMatch(false)
	case tea.KeyBackspace:
		runes := []rune(m.reportQuery)
		if len(runes) > 0 {
			m.reportQuery = string(runes[:len(runes)-1])
		}
	default:
		if key.Mod == 0 {
			m.reportQuery += key.Text
		}
	}
	return m, nil
}

func (m *ControlPaneModel) findReportMatch(next bool) {
	query := strings.ToLower(strings.TrimSpace(m.reportQuery))
	if query == "" {
		m.reportSearchMessage = "Search requires text."
		return
	}
	sections := m.reportSections()
	start := 0
	if next {
		start = m.reportSection + 1
	}
	for offset := range sections {
		index := (start + offset) % len(sections)
		section := sections[index]
		if strings.Contains(strings.ToLower(section.title+"\n"+section.body), query) {
			m.reportSection = index
			if m.reportCollapsed == nil {
				m.reportCollapsed = make(map[string]bool)
			}
			delete(m.reportCollapsed, section.title)
			m.reportSearchMessage = fmt.Sprintf("Search %q: match in %s (n: next)", m.reportQuery, section.title)
			m.scrollToReportText(section.title, query)
			return
		}
	}
	m.reportSearchMessage = fmt.Sprintf("No match for %q.", m.reportQuery)
}

func (m *ControlPaneModel) scrollToReportText(title, query string) {
	lines := m.reportLines()
	heading := 0
	for i, line := range lines {
		if strings.Contains(ansi.Strip(line), title) && strings.Contains(ansi.Strip(line), "[-]") ||
			strings.Contains(ansi.Strip(line), title) && strings.Contains(ansi.Strip(line), "[+]") {
			heading = i
			break
		}
	}
	target := heading
	if query != "" {
		for i := heading; i < len(lines); i++ {
			if strings.Contains(strings.ToLower(ansi.Strip(lines[i])), query) {
				if i-heading >= max(8, m.height-10) {
					target = i - 4
				}
				break
			}
		}
	}
	m.reportScroll = min(target, m.maximumReportScroll())
}
