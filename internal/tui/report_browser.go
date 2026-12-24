package tui

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/glamour/v2"
	glamouransi "charm.land/glamour/v2/ansi"
	glamourstyles "charm.land/glamour/v2/styles"
	"github.com/charmbracelet/x/ansi"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/report"
)

type reportSection struct {
	title, body string
	details     string
}

type reportMatch struct {
	section int
}

func (m ControlPaneModel) reportSections() []reportSection {
	if m.discovery != nil {
		result := *m.discovery
		observations := result.Observations
		result.Observations = nil
		var overview strings.Builder
		writeDiscovery(&overview, result)
		sections := []reportSection{{title: "Outcome", body: m.reportOutcomeSummary()}, {title: "Discovery", body: overview.String()}}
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
			sections = append(sections, reportSection{title: fmt.Sprintf("Attempt %d: %s", i+1, observation.Outcome), body: detail})
		}
		return appendCanonicalReportSections(sections, m.canonicalReportSections())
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
	for _, name := range slices.Sorted(maps.Keys(result.HTTP.Headers)) {
		values := result.HTTP.Headers[name]
		for _, value := range values {
			fmt.Fprintf(&httpBody, "%s: %s\n", name, value)
		}
	}
	if len(result.HTTP.Body) > 0 {
		fmt.Fprintf(&httpBody, "\nResponse body (%d bytes", len(result.HTTP.Body))
		if result.HTTP.BodyTruncated {
			httpBody.WriteString(", truncated")
		}
		fmt.Fprintf(&httpBody, "):\n%s\n", result.HTTP.Body)
	}
	httpBody.WriteString("Redirects are reported without following them; response content is bounded to 64 KiB.")
	sections := []reportSection{
		{title: "Outcome", body: m.reportOutcomeSummary()},
		{title: "TLS", body: tlsBody.String()},
		{title: "Certificate / verification", body: certificate.String()},
		{title: "HTTP", body: httpBody.String()},
	}
	return appendCanonicalReportSections(sections, m.canonicalReportSections())
}

func appendCanonicalReportSections(sections, canonical []reportSection) []reportSection {
	for _, title := range []string{"Outcome and observations", "Outcome and observations (not a complete inventory)", "Inputs", "Response headers", "Response body", "Certificate terminology"} {
		for _, section := range canonical {
			if section.title != title {
				continue
			}
			if strings.HasPrefix(title, "Outcome and observations") {
				sections[0].details = section.body
			} else {
				sections = append(sections, section)
			}
		}
	}
	return sections
}

func (m ControlPaneModel) canonicalReportSections() []reportSection {
	markdown, err := m.canonicalReportMarkdown()
	if err != nil || markdown == "" {
		return nil
	}
	var sections []reportSection
	var current *reportSection
	for _, line := range strings.Split(markdown, "\n") {
		if strings.HasPrefix(line, "## ") {
			title := strings.TrimSpace(strings.TrimPrefix(line, "## "))
			if title == "Outcome summary" {
				current = nil
				continue
			}
			sections = append(sections, reportSection{title: title})
			current = &sections[len(sections)-1]
			continue
		}
		if current != nil {
			current.body += line + "\n"
		}
	}
	for i := range sections {
		switch sections[i].title {
		case "Outcome and observations", "Outcome and observations (not a complete inventory)", "Inputs", "Response headers":
			sections[i].body = canonicalCodeFence(sections[i].body)
		default:
			sections[i].body = canonicalPlainSection(sections[i].body)
		}
	}
	return sections
}

func canonicalCodeFence(body string) string {
	lines := strings.Split(strings.TrimSpace(body), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimPrefix(line, "    ")
	}
	return "```json\n" + strings.Join(lines, "\n") + "\n```"
}

func canonicalPlainSection(body string) string {
	lines := strings.Split(strings.TrimSpace(body), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimPrefix(line, "    ")
	}
	return strings.Join(lines, "\n")
}

func (m ControlPaneModel) canonicalReportMarkdown() (string, error) {
	if m.discovery != nil {
		return report.Discovery(m.discoveryConfig, *m.discovery, report.Options{FullHeaders: true, FullQueries: true})
	}
	if m.result != nil {
		return report.HTTPS(m.reportConfig, *m.result, report.Options{FullHeaders: true, FullQueries: true})
	}
	return "", nil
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
	for i, section := range m.reportSections() {
		marker := "  "
		if i == m.reportSection && !m.reportExportFocused {
			marker = "› "
		}
		state := "[-]"
		if m.isReportCollapsed(section.title) {
			state = "[+]"
		}
		fmt.Fprintf(out, "\n%s\n", controlPaneStyles.focused.Render(marker+state+" "+section.title))
		if !m.isReportCollapsed(section.title) {
			var body string
			if isCanonicalReportSection(section.title) {
				body = renderReportMarkdown(section.body, max(10, m.width-24))
			} else {
				body = section.body
			}
			out.WriteString(body)
			if body != "" && !strings.HasSuffix(body, "\n") {
				out.WriteByte('\n')
			}
			if section.details != "" {
				out.WriteString("\nObservations:\n")
				out.WriteString(renderReportMarkdown(section.details, max(10, m.width-24)))
				out.WriteByte('\n')
			}
		}
	}
}

func (m ControlPaneModel) isReportCollapsed(title string) bool {
	collapsed, set := m.reportCollapsed[title]
	return !set || collapsed
}

func isCanonicalReportSection(title string) bool {
	switch title {
	case "Certificate terminology", "Outcome and observations", "Inputs", "Response body", "Response headers":
		return true
	default:
		return false
	}
}

func renderReportMarkdown(markdown string, width int) string {
	noColor := os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb"
	options := []glamour.TermRendererOption{glamour.WithWordWrap(width)}
	if noColor {
		options = append(options, glamour.WithStylePath(glamourstyles.NoTTYStyle))
	} else {
		style := glamourstyles.ASCIIStyleConfig
		color, bold := "39", true
		style.Heading.Color, style.Heading.Bold = &color, &bold
		style.H1.Color, style.H1.Bold = &color, &bold
		style.H2.Color, style.H2.Bold = &color, &bold
		style.H3.Color, style.H3.Bold = &color, &bold
		stringColor, numberColor, punctuationColor := "#87d787", "#ffaf5f", "#d0d0d0"
		nameColor := "#5fd7ff"
		style.CodeBlock.Chroma = &glamouransi.Chroma{
			Text:          glamouransi.StylePrimitive{Color: &punctuationColor},
			NameAttribute: glamouransi.StylePrimitive{Color: &nameColor},
			LiteralString: glamouransi.StylePrimitive{Color: &stringColor},
			LiteralNumber: glamouransi.StylePrimitive{Color: &numberColor},
			Punctuation:   glamouransi.StylePrimitive{Color: &punctuationColor},
		}
		options = append(options, glamour.WithStyles(style))
	}
	renderer, err := glamour.NewTermRenderer(options...)
	if err != nil {
		return ansi.Strip(markdown)
	}
	rendered, err := renderer.Render(markdown)
	if err != nil {
		return ansi.Strip(markdown)
	}
	return strings.TrimRight(rendered, "\n")
}

func (m *ControlPaneModel) resetReportNavigation() {
	m.reportSection = 0
	m.reportCollapsed = nil
	m.reportSearching = false
	m.reportQuery = ""
	m.reportSearchMessage = ""
	m.reportMatchIndex = -1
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
		m.reportMatchIndex = -1
		m.reportSearchInput.SetValue("")
		m.reportSearchInput.Focus()
	case 'c':
		m.clearReportSearch()
	case 'n':
		m.findReportMatch(1)
	case 'p':
		m.findReportMatch(-1)
	case tea.KeyLeft, tea.KeyRight, tea.KeyUp, tea.KeyDown:
		delta := 1
		if key.Code == tea.KeyLeft || key.Code == tea.KeyUp {
			delta = -1
		}
		m.reportSection = (m.reportSection + delta + len(sections)) % len(sections)
		m.scrollToReportText(sections[m.reportSection].title, "")
	case ' ', tea.KeyEnter:
		if m.reportCollapsed == nil {
			m.reportCollapsed = make(map[string]bool)
		}
		title := sections[m.reportSection].title
		m.reportCollapsed[title] = !m.isReportCollapsed(title)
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
		m.reportSearchInput.Blur()
		m.reportSearchMessage = "Search cancelled."
	case tea.KeyEnter:
		m.reportSearching = false
		m.reportSearchInput.Blur()
		m.findReportMatch(0)
	default:
		var command tea.Cmd
		m.reportSearchInput, command = m.reportSearchInput.Update(key)
		m.reportQuery = m.reportSearchInput.Value()
		return m, command
	}
	m.reportQuery = m.reportSearchInput.Value()
	return m, nil
}

func (m *ControlPaneModel) findReportMatch(direction int) {
	query := strings.ToLower(m.reportQuery)
	if query == "" {
		m.reportSearchMessage = "Search requires text."
		return
	}
	matches := m.reportMatches(query)
	if len(matches) == 0 {
		m.reportSearchMessage = fmt.Sprintf("No match for %q.", m.reportQuery)
		return
	}
	switch direction {
	case 0:
		m.reportMatchIndex = 0
	case 1:
		m.reportMatchIndex = (m.reportMatchIndex + 1) % len(matches)
	case -1:
		m.reportMatchIndex = (m.reportMatchIndex - 1 + len(matches)) % len(matches)
	}
	match := matches[m.reportMatchIndex]
	sections := m.reportSections()
	if match.section >= 0 && match.section < len(sections) {
		m.reportSection = match.section
		if m.reportCollapsed == nil {
			m.reportCollapsed = make(map[string]bool)
		}
		m.reportCollapsed[sections[match.section].title] = false
		m.reportSearchMessage = fmt.Sprintf("Match %d/%d: %s", m.reportMatchIndex+1, len(matches), sections[match.section].title)
		m.scrollToReportText(sections[match.section].title, query)
		return
	}
	m.reportSearchMessage = fmt.Sprintf("Match %d/%d", m.reportMatchIndex+1, len(matches))
	m.reportScroll = 0
}

func (m ControlPaneModel) reportMatches(query string) []reportMatch {
	markdown, err := m.canonicalReportMarkdown()
	if err != nil || markdown == "" {
		return nil
	}
	logical := strings.ToLower(ansi.Strip(markdown))
	sections := m.reportSections()
	var matches []reportMatch
	sectionTitle := ""
	lineCursor := 0
	sectionOccurrences := make(map[string]int)
	for offset := 0; offset < len(logical); {
		index := strings.Index(logical[offset:], query)
		if index < 0 {
			break
		}
		start := offset + index
		for lineCursor <= start {
			lineEnd := strings.IndexByte(logical[lineCursor:], '\n')
			if lineEnd < 0 {
				lineEnd = len(logical) - lineCursor
			}
			line := logical[lineCursor : lineCursor+lineEnd]
			if strings.HasPrefix(line, "## ") {
				sectionTitle = strings.TrimSpace(strings.TrimPrefix(line, "## "))
			}
			if start <= lineCursor+lineEnd {
				break
			}
			lineCursor += lineEnd + 1
		}
		if strings.EqualFold(sectionTitle, "Outcome summary") {
			matches = append(matches, reportMatch{section: 0})
			offset = start + len(query)
			continue
		}
		occurrence := sectionOccurrences[sectionTitle]
		sectionOccurrences[sectionTitle]++
		sectionIndex := reportMatchSection(sections, sectionTitle, query, occurrence)
		matches = append(matches, reportMatch{section: sectionIndex})
		offset = start + len(query)
	}
	return matches
}

func reportMatchSection(sections []reportSection, canonicalTitle, query string, occurrence int) int {
	for i, section := range sections {
		if isCanonicalReportSection(section.title) || section.title == "Outcome" {
			continue
		}
		count := reportOccurrenceCount(strings.ToLower(section.body), query)
		if occurrence < count {
			return i
		}
		occurrence -= count
	}
	if strings.HasPrefix(canonicalTitle, "outcome and observations") {
		return 0
	}
	for i, section := range sections {
		if strings.EqualFold(section.title, canonicalTitle) {
			return i
		}
	}
	return -1
}

func reportOccurrenceCount(content, query string) int {
	count := 0
	for offset := 0; offset < len(content); {
		index := strings.Index(content[offset:], query)
		if index < 0 {
			break
		}
		offset += index + len(query)
		count++
	}
	return count
}

func (m *ControlPaneModel) clearReportSearch() {
	m.reportSearching = false
	m.reportQuery = ""
	m.reportSearchInput.SetValue("")
	m.reportSearchInput.Blur()
	m.reportSearchMessage = ""
	m.reportMatchIndex = -1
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
		if matchLine := reportMatchLine(lines, heading, query); matchLine >= 0 {
			target = max(heading, matchLine-max(4, (m.height-9)/2))
		}
	}
	m.reportScroll = min(target, m.maximumReportScroll())
}

func reportMatchLine(lines []string, start int, query string) int {
	var joined strings.Builder
	lineStarts := make([]int, len(lines))
	for i := start; i < len(lines); i++ {
		lineStarts[i] = joined.Len()
		joined.WriteString(strings.TrimSpace(ansi.Strip(lines[i])))
		joined.WriteByte(' ')
	}
	index := strings.Index(strings.ToLower(joined.String()), strings.ToLower(query))
	if index < 0 {
		return -1
	}
	for i := start; i < len(lines); i++ {
		lineEnd := lineStarts[i] + len(strings.TrimSpace(ansi.Strip(lines[i])))
		if index < lineEnd {
			return i
		}
	}
	return -1
}
