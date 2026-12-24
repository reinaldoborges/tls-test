package tui

import (
	"crypto/fips140"
	"crypto/tls"
	"fmt"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/reinaldoborges/tls-test/internal/discoveryversions"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

type capabilityChoice struct {
	id          string
	label       string
	legacy      bool
	unsupported string
	tls13Only   bool
}

const (
	selectorFilterFocus = iota
	selectorListFocus
	selectorApplyFocus
	selectorCancelFocus
)

// capabilitySelector is a draft: applying it is the only way to change inputs.
type capabilitySelector struct {
	kind        string
	title       string
	choices     []capabilityChoice
	selected    map[string]bool
	mode        string
	initialized bool
	snapshot    bool
	searching   bool
	query       string
	filterInput textinput.Model
	cursor      int
	focus       int
	message     string
}

func offerKindForFocus(focus int) (string, bool) {
	switch focus {
	case controlPaneMinimumFocus:
		return "versions", true
	case controlPaneCipherFocus:
		return "cipher", true
	case controlPaneTLS13CipherFocus:
		return "tls13-cipher-suites", true
	case controlPaneGroupsFocus:
		return "groups", true
	case controlPaneSignatureFocus:
		return "signatures", true
	default:
		return "", false
	}
}

func offerKindForLine(line string) (string, int, bool) {
	switch {
	case strings.Contains(line, "TLS versions:"):
		return "versions", controlPaneMinimumFocus, true
	case strings.Contains(line, "TLS 1.3 cipher suites:"):
		return "tls13-cipher-suites", controlPaneTLS13CipherFocus, true
	case strings.Contains(line, "Cipher suites ≤1.2:"):
		return "cipher", controlPaneCipherFocus, true
	case strings.Contains(line, "Key exchange groups:"):
		return "groups", controlPaneGroupsFocus, true
	case strings.Contains(line, "TLS signature schemes:"):
		return "signatures", controlPaneSignatureFocus, true
	default:
		return "", 0, false
	}
}

func (m ControlPaneModel) offerMode(kind string) string {
	switch kind {
	case "versions":
		if m.versionMode != "" {
			return m.versionMode
		}
		if m.tlsInputs[0].Value() != "" || m.tlsInputs[1].Value() != "" || m.tlsInputs[7].Value() != "" {
			return "explicit"
		}
	case "cipher":
		if m.cipherMode != "" {
			return m.cipherMode
		}
		if value := strings.TrimSpace(m.tlsInputs[2].Value()); value != "" && value != "default" {
			return "explicit"
		}
	case "tls13-cipher-suites":
		if m.tls13CipherSuiteMode != "" {
			return m.tls13CipherSuiteMode
		}
		if strings.TrimSpace(m.tls13CipherSuites) != "" {
			return "explicit"
		}
	case "groups":
		if m.groupMode != "" {
			return m.groupMode
		}
		if value := strings.TrimSpace(m.tlsInputs[5].Value()); value != "" && !strings.EqualFold(value, "default") {
			return "explicit"
		}
	case "signatures":
		if m.signatureMode != "" {
			return m.signatureMode
		}
		if value := strings.TrimSpace(m.tlsInputs[8].Value()); value != "" && !strings.EqualFold(value, "default") {
			return "explicit"
		}
	}
	return "default"
}

func (m ControlPaneModel) offerSelections(kind string) string {
	switch kind {
	case "versions":
		if m.versionSelections != "" {
			return m.versionSelections
		}
		if m.versionMode == "" && (m.tlsInputs[0].Value() != "" || m.tlsInputs[1].Value() != "") {
			return m.tlsInputs[0].Value() + "–" + m.tlsInputs[1].Value()
		}
	case "cipher":
		return m.tlsInputs[2].Value()
	case "tls13-cipher-suites":
		return m.tls13CipherSuites
	case "groups":
		if m.groupSelections != "" {
			return m.groupSelections
		}
		return m.tlsInputs[5].Value()
	case "signatures":
		if m.signatureSelections != "" {
			return m.signatureSelections
		}
		return m.tlsInputs[8].Value()
	}
	return ""
}

func offerSelectionSummary(value string) string {
	switch value = strings.TrimSpace(value); {
	case value == "" || strings.EqualFold(value, "default"):
		return "no saved explicit selections"
	case strings.EqualFold(value, "none"):
		return "none selected"
	default:
		return strings.ReplaceAll(value, ",", ", ")
	}
}

func (m ControlPaneModel) offerModeControls(mode, selections string) string {
	if mode == "explicit" && selections == "no saved explicit selections" {
		selections = "none selected"
	}
	active := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#67e8f9"))
	inactive := lipgloss.NewStyle().Foreground(lipgloss.Color("#8196b1"))
	defaultMode := active.Render("[Default]")
	explicitMode := inactive.Render("Explicit")
	if mode == "explicit" {
		defaultMode = inactive.Render("Default")
		explicitMode = active.Render("[Explicit]")
	}
	return fmt.Sprintf("%s  %s  • %s",
		defaultMode, explicitMode, selections)
}

func (m *ControlPaneModel) changeOfferMode(kind, mode string) {
	if m.offerMode(kind) == mode {
		return
	}
	if mode == "explicit" && httpscheck.SelectedBackend(m.backend) == httpscheck.BackendOpenSSL {
		m.validation = "OpenSSL supports default offers only; explicit selections are unavailable."
		return
	}
	switch kind {
	case "versions":
		m.openVersionSelector()
	case "cipher":
		m.openCipherSelector()
	case "tls13-cipher-suites":
		m.openTLS13CipherSuiteSelector()
	case "groups":
		m.openGroupSelector()
	case "signatures":
		m.openSignatureSelector()
	default:
		return
	}
	key := 'e'
	if mode == "default" {
		key = 'd'
	}
	m.updateSelector(tea.KeyPressMsg{Code: key})
	m.applySelector()
}

func newSelectorFilter() textinput.Model {
	filter := textinput.New()
	filter.Prompt = ""
	filter.Placeholder = "type to filter choices"
	filter.SetWidth(36)
	styleControlInput(&filter)
	filter.Blur()
	return filter
}

func (m *ControlPaneModel) openCipherSelector() {
	selected := make(map[string]bool)
	value := strings.TrimSpace(m.tlsInputs[2].Value())
	if value != "" && value != "default" && value != "none" {
		for _, name := range strings.Split(value, ",") {
			selected[strings.TrimSpace(name)] = true
		}
	}
	var choices []capabilityChoice
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if len(suite.SupportedVersions) == 1 && suite.SupportedVersions[0] == tls.VersionTLS13 {
			continue
		}
		choices = append(choices, capabilityChoice{id: suite.Name, label: suite.Name, legacy: suite.Insecure})
	}
	for name := range selected {
		found := false
		for _, choice := range choices {
			found = found || choice.id == name
		}
		if !found {
			choices = append(choices, capabilityChoice{id: name, label: name + " (unsupported)"})
		}
	}
	mode := m.cipherMode
	if mode == "" {
		mode = "default"
		if value != "" && value != "default" {
			mode = "explicit"
		}
	}
	m.selector = &capabilitySelector{
		kind: "cipher", title: "TLS 1.0–1.2 cipher suites", choices: choices, selected: selected,
		mode: mode, initialized: m.cipherInitialized || mode == "explicit" || len(selected) != 0,
		filterInput: newSelectorFilter(), focus: selectorListFocus,
	}
	m.configScroll = 0
}

func (m ControlPaneModel) cipherCategoryStatus() string {
	if m.cipherMode != "explicit" {
		return ""
	}
	settings := testconfig.TLSSettings{
		Minimum: m.tlsInputs[0].Value(), Maximum: m.tlsInputs[1].Value(),
		VersionMode: m.versionMode, Versions: m.versionSelections,
		CipherMode: m.cipherMode, CipherSuites: m.tlsInputs[2].Value(),
		AllowLegacy: m.tlsInputs[3].Value(),
	}
	versions, err := settings.ActiveVersions()
	if err != nil {
		return err.Error()
	}
	if len(versions) == 1 && versions[0] == tls.VersionTLS13 {
		return "inactive for TLS 1.3"
	}
	if httpscheck.SelectedBackend(m.backend) == httpscheck.BackendOpenSSL {
		return "OpenSSL unavailable; retained selections cannot be used"
	}
	config := testconfig.Config{
		FormatVersion: testconfig.CurrentFormatVersion, Operation: testconfig.HTTPSOperation,
		URL: "https://example.test", TrustPolicy: testconfig.TrustSystem, TLS: settings,
	}
	if err := config.Validate(); err != nil {
		return err.Error()
	}
	return ""
}

var groupChoices = []capabilityChoice{
	{id: "X25519", label: "X25519 — classical"},
	{id: "CurveP256", label: "CurveP256 — classical"},
	{id: "CurveP384", label: "CurveP384 — classical"},
	{id: "CurveP521", label: "CurveP521 — classical"},
	{id: "X25519MLKEM768", label: "X25519MLKEM768 — hybrid", tls13Only: true},
	{id: "SecP256r1MLKEM768", label: "SecP256r1MLKEM768 — hybrid", tls13Only: true},
	{id: "SecP384r1MLKEM1024", label: "SecP384r1MLKEM1024 — hybrid", tls13Only: true},
	{id: "MLKEM1024", label: "MLKEM1024 — post-quantum", tls13Only: true},
}

var versionChoices = []capabilityChoice{
	{id: "1.0", label: "TLS 1.0", legacy: true},
	{id: "1.1", label: "TLS 1.1", legacy: true},
	{id: "1.2", label: "TLS 1.2"},
	{id: "1.3", label: "TLS 1.3"},
}

var tls13CipherSuiteChoices = func() []capabilityChoice {
	suites := httpscheck.TLS13CipherSuiteCatalog()
	choices := make([]capabilityChoice, 0, len(suites))
	for _, suite := range suites {
		choices = append(choices, capabilityChoice{id: suite.Name, label: suite.Name})
	}
	return choices
}()

func (s capabilitySelector) visible() []capabilityChoice {
	var visible []capabilityChoice
	for _, choice := range s.choices {
		if strings.Contains(strings.ToLower(choice.label), strings.ToLower(s.query)) {
			visible = append(visible, choice)
		}
	}
	return visible
}

func (m *ControlPaneModel) openVersionSelector() {
	selected := make(map[string]bool)
	for _, version := range strings.Split(m.versionSelections, ",") {
		if version != "" {
			selected[version] = true
		}
	}
	mode := m.versionMode
	initialized := m.versionInitialized || len(selected) > 0
	if mode == "" && (m.tlsInputs[0].Value() != "" || m.tlsInputs[1].Value() != "" || m.tlsInputs[7].Value() != "") {
		settings := testconfig.TLSSettings{Minimum: m.tlsInputs[0].Value(), Maximum: m.tlsInputs[1].Value()}
		versions, err := settings.ActiveVersions()
		if m.configOperation == testconfig.DiscoveryOperation && m.tlsInputs[7].Value() != "" {
			versions, err = parseDiscoveryVersions(m.tlsInputs[7].Value())
		}
		if err == nil {
			for _, version := range versions {
				selected[strings.TrimPrefix(tls.VersionName(version), "TLS ")] = true
			}
			mode, initialized = "explicit", true
		}
	}
	if mode == "" {
		mode = "default"
	}
	m.selector = &capabilitySelector{
		kind: "versions", title: "TLS versions", choices: versionChoices, selected: selected,
		mode: mode, initialized: initialized || mode == "explicit", snapshot: m.versionSnapshot,
		filterInput: newSelectorFilter(), focus: selectorListFocus,
	}
	m.configScroll = 0
}

func (m *ControlPaneModel) openTLS13CipherSuiteSelector() {
	selected := make(map[string]bool)
	for _, suite := range strings.Split(m.tls13CipherSuites, ",") {
		suite = strings.TrimSpace(suite)
		if suite != "" {
			selected[suite] = true
		}
	}
	mode := m.tls13CipherSuiteMode
	if mode == "" {
		mode = "default"
	}
	m.selector = &capabilitySelector{
		kind: "tls13-cipher-suites", title: "TLS 1.3 cipher suites",
		choices: tls13CipherSuiteChoices, selected: selected, mode: mode,
		initialized: m.tls13CipherSuiteInitialized || len(selected) > 0,
		snapshot:    m.tls13CipherSuiteSnapshot,
		filterInput: newSelectorFilter(), focus: selectorListFocus,
	}
	m.configScroll = 0
}

func (m *ControlPaneModel) openSignatureSelector() {
	selected := make(map[string]bool)
	for _, name := range strings.Split(m.signatureSelections, ",") {
		name = strings.TrimSpace(name)
		if name != "" {
			selected[name] = true
		}
	}
	mode := m.signatureMode
	if mode == "" {
		mode = "default"
	}
	choices := make([]capabilityChoice, 0)
	cursor := 0
	for index, scheme := range httpscheck.SignatureSchemeCatalog() {
		reason := "Go TLS client cannot constrain its advertised offer"
		if !scheme.GoSupported {
			reason = "unsupported by Go crypto/tls"
		}
		choices = append(choices, capabilityChoice{
			id: scheme.Name, label: scheme.Name,
			unsupported: reason,
		})
		if selected[scheme.Name] {
			cursor = index
		}
	}
	m.selector = &capabilitySelector{
		kind: "signatures", title: "TLS signature schemes", choices: choices, selected: selected,
		mode: mode, initialized: m.signatureInitialized || len(selected) > 0,
		cursor:      cursor,
		filterInput: newSelectorFilter(), focus: selectorListFocus,
	}
	m.configScroll = 0
}

func (m ControlPaneModel) signatureCategoryStatus() string {
	if m.signatureMode != "explicit" {
		return ""
	}
	versions, err := (testconfig.TLSSettings{
		Minimum: m.tlsInputs[0].Value(), Maximum: m.tlsInputs[1].Value(),
		VersionMode: m.versionMode, Versions: m.versionSelections,
	}).ActiveVersions()
	if err == nil && m.configOperation == testconfig.DiscoveryOperation &&
		m.versionMode == "" && m.tlsInputs[7].Value() != "" {
		versions, err = parseDiscoveryVersions(m.tlsInputs[7].Value())
	}
	if err != nil {
		return "Validate TLS versions before activating these selections."
	}
	active := false
	for _, version := range versions {
		if version >= tls.VersionTLS12 {
			active = true
			break
		}
	}
	if !active {
		return "Inactive for TLS 1.0/1.1; selection retained."
	}
	schemes, _, err := httpscheck.ParseSignatureSchemes(m.signatureSelections)
	if err != nil {
		return err.Error()
	}
	if len(schemes) == 0 {
		return "Select at least one signature scheme before starting."
	}
	if httpscheck.SelectedBackend(m.backend) == httpscheck.BackendOpenSSL {
		return "OpenSSL explicit signature selection is unavailable; selection is retained."
	}
	selected := make(map[uint16]bool, len(schemes))
	for _, id := range schemes {
		selected[id] = true
	}
	for _, scheme := range httpscheck.SignatureSchemeCatalog() {
		if selected[scheme.ID] && !scheme.GoSupported {
			return fmt.Sprintf("%s is unsupported by Go crypto/tls.", scheme.Name)
		}
	}
	return "Go crypto/tls cannot constrain the advertised signature_algorithms offer."
}

func (m *ControlPaneModel) openGroupSelector() {
	mode := m.groupMode
	selections := m.groupSelections
	if mode == "" {
		mode = "default"
		if value := strings.TrimSpace(m.tlsInputs[5].Value()); value != "" && !strings.EqualFold(value, "default") {
			mode = "explicit"
			selections = value
		}
	}
	selected := make(map[string]bool)
	for _, name := range strings.Split(selections, ",") {
		name = strings.TrimSpace(name)
		if name != "" {
			selected[name] = true
		}
	}
	if selections == "" && mode == "explicit" {
		for _, name := range strings.Split(m.tlsInputs[5].Value(), ",") {
			name = strings.TrimSpace(name)
			if name != "" && !strings.EqualFold(name, "none") {
				selected[name] = true
			}
		}
	}
	m.selector = &capabilitySelector{
		kind: "groups", title: "Key exchange groups", choices: groupChoices,
		selected: selected, mode: mode, initialized: mode == "explicit",
		filterInput: newSelectorFilter(), focus: selectorListFocus,
	}
	m.configScroll = 0
}

func (m ControlPaneModel) versionCategoryStatus() string {
	if httpscheck.SelectedBackend(m.backend) == httpscheck.BackendOpenSSL {
		if m.offerMode("versions") != "explicit" {
			return ""
		}
		return "OpenSSL explicit version selection is unavailable; selections are retained."
	}
	if m.versionMode != "explicit" {
		return ""
	}
	versions, err := discoveryversions.Parse(m.versionSelections)
	if err != nil {
		return err.Error()
	}
	if versions == nil {
		versions = []uint16{}
	}
	allowLegacy, err := testconfig.ParseOptIn(m.tlsInputs[3].Value())
	if err != nil {
		return err.Error()
	}
	options := httpscheck.TLSOptions{Versions: versions, AllowLegacy: allowLegacy}
	if err := options.ValidateVersions(m.configOperation == testconfig.DiscoveryOperation); err != nil {
		return err.Error()
	}
	return ""
}

func (m ControlPaneModel) tls13CipherSuiteCategoryStatus() string {
	suites, explicit, err := testconfig.ParseTLS13CipherSuites(m.tls13CipherSuites)
	if err != nil {
		return err.Error()
	}
	if m.tls13CipherSuiteMode != "explicit" {
		return ""
	}
	if !explicit {
		suites = []uint16{}
	}
	versions, err := m.activeVersionsForTLS13Suites()
	if err != nil {
		return err.Error()
	}
	active := false
	for _, version := range versions {
		if version == tls.VersionTLS13 {
			active = true
			break
		}
	}
	if !active {
		return ""
	}
	options := httpscheck.TLSOptions{TLS13CipherSuites: suites}
	if err := options.ValidateTLS13CipherSuites(m.backend, versions); err != nil {
		return err.Error()
	}
	return ""
}

func (m ControlPaneModel) activeVersionsForTLS13Suites() ([]uint16, error) {
	settings := testconfig.TLSSettings{
		Minimum: m.tlsInputs[0].Value(), Maximum: m.tlsInputs[1].Value(),
		VersionMode: m.versionMode, Versions: m.versionSelections,
	}
	if m.configOperation == testconfig.DiscoveryOperation &&
		m.versionMode == "" && strings.TrimSpace(m.tlsInputs[7].Value()) != "" {
		return parseDiscoveryVersions(m.tlsInputs[7].Value())
	}
	return settings.ActiveVersions()
}

func (m *ControlPaneModel) updateSelector(message tea.KeyPressMsg) tea.Cmd {
	s := m.selector
	if message.Code == tea.KeyEscape {
		s.filterInput.Blur()
		m.selector = nil
		m.ensureControlFocusVisible()
		return nil
	}
	if message.Code == tea.KeyTab {
		direction := 1
		if message.Mod&tea.ModShift != 0 {
			direction = -1
		}
		order := []int{selectorFilterFocus, selectorListFocus, selectorApplyFocus, selectorCancelFocus}
		position := 0
		for i, focus := range order {
			if focus == s.focus {
				position = i
				break
			}
		}
		return m.setSelectorFocus(order[(position+direction+len(order))%len(order)])
	}
	if s.focus == selectorApplyFocus || s.focus == selectorCancelFocus {
		switch message.Code {
		case tea.KeyLeft, tea.KeyRight:
			if s.focus == selectorApplyFocus {
				return m.setSelectorFocus(selectorCancelFocus)
			}
			return m.setSelectorFocus(selectorApplyFocus)
		case tea.KeyUp:
			return m.setSelectorFocus(selectorListFocus)
		case tea.KeyEnter, tea.KeySpace:
			if s.focus == selectorApplyFocus {
				m.applySelector()
			} else {
				s.filterInput.Blur()
				m.selector = nil
				m.ensureControlFocusVisible()
			}
		}
		return nil
	}
	if s.focus == selectorFilterFocus {
		if message.Code == tea.KeyEnter {
			return m.setSelectorFocus(selectorListFocus)
		}
		var command tea.Cmd
		s.filterInput, command = s.filterInput.Update(message)
		s.query = s.filterInput.Value()
		s.cursor = 0
		return command
	}
	if message.Code == '/' {
		return m.setSelectorFocus(selectorFilterFocus)
	}
	switch message.Code {
	case 'd':
		s.mode = "default"
		s.message = ""
	case 'e':
		if s.mode != "explicit" && httpscheck.SelectedBackend(m.backend) == httpscheck.BackendOpenSSL {
			s.message = "OpenSSL supports default offers only; explicit selections are unavailable."
			return nil
		}
		s.mode = "explicit"
		if !s.initialized {
			s.initialized = true
			if s.kind == "signatures" {
				s.message = "Backend signature defaults are not exposed; choose schemes explicitly."
			} else if s.kind == "groups" {
				s.message = "Backend defaults cannot be enumerated as an accurate snapshot; choose groups explicitly."
			} else if httpscheck.SelectedBackend(m.backend) == httpscheck.BackendGo {
				if s.kind == "tls13-cipher-suites" {
					if defaults, known := httpscheck.DefaultTLS13CipherSuites(m.backend); known {
						for _, id := range defaults {
							s.selected[httpscheck.TLS13CipherSuiteName(id)] = true
						}
						s.snapshot = true
					} else {
						s.message = "Backend defaults are unknown; choices are required."
					}
				} else if s.kind == "versions" {
					s.selected["1.2"], s.selected["1.3"] = true, true
					s.snapshot = true
				} else if s.kind == "cipher" {
					s.message = "Backend defaults are unknown; choices are required."
				}
			} else {
				s.message = "Backend defaults are unknown; choices are required."
			}
		}
	case tea.KeyUp, tea.KeyDown:
		visible := s.visible()
		if len(visible) > 0 {
			if message.Code == tea.KeyUp {
				s.cursor = (s.cursor + len(visible) - 1) % len(visible)
			} else {
				s.cursor = (s.cursor + 1) % len(visible)
			}
		}
	case ' ':
		visible := s.visible()
		if s.mode != "explicit" {
			s.message = "Choose explicit mode before editing selections."
		} else if len(visible) > 0 {
			choice := visible[min(s.cursor, len(visible)-1)]
			allowLegacy, _ := testconfig.ParseOptIn(m.tlsInputs[3].Value())
			if httpscheck.SelectedBackend(m.backend) == httpscheck.BackendOpenSSL && !s.selected[choice.id] {
				s.message = "OpenSSL supports default offers only; explicit selections are unavailable."
			} else if s.kind == "versions" && choice.legacy && !s.selected[choice.id] && !allowLegacy {
				s.message = "Legacy choices require explicit legacy opt-in."
			} else if s.kind == "versions" && choice.legacy && !s.selected[choice.id] && fips140.Enabled() {
				s.message = "TLS 1.0 and 1.1 are unavailable under local FIPS policy."
			} else if s.kind == "groups" {
				if reason := m.groupChoiceUnavailable(choice.id); reason != "" && !s.selected[choice.id] {
					s.message = reason
					return nil
				}
				s.selected[choice.id] = !s.selected[choice.id]
				s.message = ""
			} else {
				s.selected[choice.id] = !s.selected[choice.id]
				s.message = ""
			}
		}
	case tea.KeyEnter:
		m.applySelector()
	}
	return nil
}

func (m *ControlPaneModel) setSelectorFocus(focus int) tea.Cmd {
	s := m.selector
	if s.focus == selectorFilterFocus {
		s.filterInput.Blur()
	}
	s.focus = focus
	if focus == selectorFilterFocus {
		m.configScroll = 0
		return s.filterInput.Focus()
	}
	if focus == selectorListFocus {
		m.configScroll = 0
	} else {
		lines := strings.Split(ansi.Strip(ansi.Wordwrap(m.selectorContent(), max(1, m.width-4), " ")), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			if strings.Contains(lines[i], "│") && strings.Contains(lines[i], "Apply") {
				m.configScroll = max(0, min(i-1, len(lines)-max(4, m.height-9)))
				break
			}
		}
	}
	return nil
}

func (m *ControlPaneModel) applySelector() {
	s := m.selector
	var values []string
	for _, choice := range s.choices {
		if s.selected[choice.id] {
			values = append(values, choice.id)
		}
	}
	switch s.kind {
	case "cipher":
		m.cipherMode, m.cipherInitialized = s.mode, s.initialized
		m.tlsInputs[2].SetValue(strings.Join(values, ","))
	case "tls13-cipher-suites":
		m.tls13CipherSuiteMode = s.mode
		m.tls13CipherSuites = strings.Join(values, ",")
		m.tls13CipherSuiteInitialized = s.initialized
		m.tls13CipherSuiteSnapshot = s.snapshot
	case "signatures":
		m.signatureMode, m.signatureSelections, m.signatureInitialized = s.mode, strings.Join(values, ","), s.initialized
		m.tlsInputs[8].SetValue(signatureSelectorInput(m.signatureMode, m.signatureSelections))
	case "groups":
		m.groupMode, m.groupSelections = s.mode, strings.Join(values, ",")
		m.selectedGroups = make([]bool, len(groupChoices))
		for index, choice := range groupChoices {
			m.selectedGroups[index] = s.selected[choice.id]
		}
		m.defaultGroupSelected = s.mode != "explicit"
		m.syncGroupInput()
	default:
		m.versionMode, m.versionSelections, m.versionInitialized = s.mode, strings.Join(values, ","), s.initialized
		m.versionSnapshot = s.snapshot
		m.tlsInputs[0].SetValue("")
		m.tlsInputs[1].SetValue("")
	}
	s.filterInput.Blur()
	m.validation = ""
	m.selector = nil
	m.ensureControlFocusVisible()
}

func (m ControlPaneModel) selectorContent() string {
	s := m.selector
	var out strings.Builder
	fmt.Fprintf(&out, "%s — backend %s\n", s.title, httpscheck.SelectedBackend(m.backend))
	fmt.Fprintf(&out, "%s (d: default, e: explicit)\n", controlPaneStyles.focused.Render("Mode: "+s.mode))
	if s.kind == "groups" {
		out.WriteString("inactive: requires TLS 1.3\n")
	}
	if s.kind == "signatures" {
		out.WriteString("Explicit choices are the exact allowed set; list order is not a preference.\n")
	}
	if s.snapshot {
		out.WriteString("Initially prefilled with a Go default snapshot; selections may have changed.\n")
	}
	if httpscheck.SelectedBackend(m.backend) == httpscheck.BackendOpenSSL {
		out.WriteString("OpenSSL unavailable for explicit choices; defaults are unknown.\n")
	}
	if s.kind == "tls13-cipher-suites" && httpscheck.SelectedBackend(m.backend) == httpscheck.BackendGo {
		out.WriteString("Go crypto/tls cannot enforce an explicit TLS 1.3 cipher suite selection.\n")
	}
	count := 0
	for _, selected := range s.selected {
		if selected {
			count++
		}
	}
	fmt.Fprintf(&out, "Selected: %d / %d", count, len(s.choices))
	if s.mode == "default" {
		out.WriteString(" (retained; defaults active)")
	}
	out.WriteString(".\nFilter: ")
	if s.focus == selectorFilterFocus {
		out.WriteString("› ")
	}
	out.WriteString(s.filterInput.View())
	out.WriteByte('\n')
	if s.message != "" {
		fmt.Fprintf(&out, "%s\n", s.message)
	}
	visible := s.visible()
	start := max(0, s.cursor-4)
	visibleLimit := 6
	if s.kind == "groups" {
		start = 0
		visibleLimit = len(visible)
	}
	end := min(len(visible), start+visibleLimit)
	for i := start; i < end; i++ {
		choice := visible[i]
		cursor, mark, note := " ", " ", ""
		if i == s.cursor && s.focus == selectorListFocus {
			cursor = "›"
		}
		if s.selected[choice.id] {
			mark = "x"
		}
		if choice.legacy {
			note = " (legacy; opt-in required)"
			if fips140.Enabled() {
				note += " (unavailable under FIPS)"
			}
		}
		if httpscheck.SelectedBackend(m.backend) == httpscheck.BackendOpenSSL {
			note += " (explicit selection unavailable)"
		} else if s.kind == "tls13-cipher-suites" {
			note += " (explicit active selection unsupported by Go)"
		} else if choice.unsupported != "" {
			note += " (" + choice.unsupported + ")"
		}
		if s.kind == "groups" {
			if reason := m.groupChoiceUnavailable(choice.id); reason != "" {
				note += " (unavailable: " + reason + ")"
			} else if choice.tls13Only && m.groupChoiceInactive(choice.id) {
				note += " (inactive: requires TLS 1.3)"
			}
		}
		fmt.Fprintf(&out, "%s [%s] %s%s\n", cursor, mark, choice.label, note)
	}
	out.WriteString("/: filter • Tab: Filter → list → Apply → Cancel\n")
	out.WriteString("↑/↓: move • Space: toggle • Enter: Apply shortcut • Esc: cancel\n")
	writeControlButtonPair(&out, s.focus == selectorApplyFocus, "Apply",
		s.focus == selectorCancelFocus, "Cancel")
	return out.String()
}
