package tui

import (
	"crypto/fips140"
	"crypto/tls"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/discoveryversions"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

type capabilityChoice struct {
	id        string
	label     string
	legacy    bool
	tls13Only bool
}

// capabilitySelector is a draft: applying it is the only way to change inputs.
type capabilitySelector struct {
	category    string
	title       string
	choices     []capabilityChoice
	selected    map[string]bool
	mode        string
	initialized bool
	snapshot    bool
	searching   bool
	query       string
	cursor      int
	message     string
}

var groupChoices = []capabilityChoice{
	{id: "X25519", label: "X25519 — classical"},
	{id: "CurveP256", label: "CurveP256 — classical"},
	{id: "CurveP384", label: "CurveP384 — classical"},
	{id: "CurveP521", label: "CurveP521 — classical"},
	{id: "X25519MLKEM768", label: "X25519MLKEM768 — hybrid: X25519 + ML-KEM-768", tls13Only: true},
	{id: "SecP256r1MLKEM768", label: "SecP256r1MLKEM768 — hybrid: P-256 + ML-KEM-768", tls13Only: true},
	{id: "SecP384r1MLKEM1024", label: "SecP384r1MLKEM1024 — hybrid: P-384 + ML-KEM-1024", tls13Only: true},
	{id: "MLKEM1024", label: "MLKEM1024 — pure post-quantum", tls13Only: true},
}

var versionChoices = []capabilityChoice{
	{id: "1.0", label: "TLS 1.0", legacy: true},
	{id: "1.1", label: "TLS 1.1", legacy: true},
	{id: "1.2", label: "TLS 1.2"},
	{id: "1.3", label: "TLS 1.3"},
}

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
		category: "versions", title: "TLS versions", choices: versionChoices, selected: selected,
		mode: mode, initialized: initialized || mode == "explicit", snapshot: m.versionSnapshot,
	}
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
		category: "groups", title: "Key exchange groups", choices: groupChoices,
		selected: selected, mode: mode, initialized: mode == "explicit",
	}
}

func (m ControlPaneModel) versionCategoryStatus() string {
	if httpscheck.SelectedBackend(m.backend) == httpscheck.BackendOpenSSL {
		return "OpenSSL is unavailable; these selections cannot be used."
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

func (m *ControlPaneModel) updateSelector(message tea.KeyPressMsg) {
	s := m.selector
	if s.searching {
		switch message.Code {
		case tea.KeyEscape, tea.KeyEnter:
			s.searching = false
		case tea.KeyBackspace:
			runes := []rune(s.query)
			if len(runes) > 0 {
				s.query = string(runes[:len(runes)-1])
			}
			s.cursor = 0
		default:
			if message.Mod == 0 {
				s.query += message.Text
				s.cursor = 0
			}
		}
		return
	}
	switch message.Code {
	case tea.KeyEscape:
		m.selector = nil
	case '/':
		s.searching = true
	case 'd':
		s.mode = "default"
		s.message = ""
	case 'e':
		s.mode = "explicit"
		if !s.initialized {
			s.initialized = true
			if s.category == "versions" && httpscheck.SelectedBackend(m.backend) == httpscheck.BackendGo {
				s.selected["1.2"], s.selected["1.3"] = true, true
				s.snapshot = true
			} else if s.category == "groups" {
				s.message = "Backend defaults cannot be enumerated as an accurate snapshot; choose groups explicitly."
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
			if s.category == "versions" && choice.legacy && !s.selected[choice.id] && !allowLegacy {
				s.message = "TLS 1.0 and 1.1 require explicit legacy opt-in."
			} else if s.category == "versions" && choice.legacy && !s.selected[choice.id] && fips140.Enabled() {
				s.message = "TLS 1.0 and 1.1 are unavailable under local FIPS policy."
			} else if s.category == "groups" {
				if reason := m.groupChoiceUnavailable(choice.id); reason != "" && !s.selected[choice.id] {
					s.message = reason
					return
				}
				s.selected[choice.id] = !s.selected[choice.id]
				s.message = ""
			} else {
				s.selected[choice.id] = !s.selected[choice.id]
				s.message = ""
			}
		}
	case tea.KeyEnter:
		var values []string
		for _, choice := range s.choices {
			if s.selected[choice.id] {
				values = append(values, choice.id)
			}
		}
		if s.category == "groups" {
			m.groupMode, m.groupSelections = s.mode, strings.Join(values, ",")
			m.selectedGroups = make([]bool, len(groupChoices))
			for index, choice := range groupChoices {
				m.selectedGroups[index] = s.selected[choice.id]
			}
			m.defaultGroupSelected = s.mode != "explicit"
			m.syncGroupInput()
		} else {
			m.versionMode, m.versionSelections, m.versionInitialized = s.mode, strings.Join(values, ","), s.initialized
			m.versionSnapshot = s.snapshot
			m.tlsInputs[0].SetValue("")
			m.tlsInputs[1].SetValue("")
		}
		m.validation = ""
		m.selector = nil
	}
}

func (m ControlPaneModel) selectorContent() string {
	s := m.selector
	var out strings.Builder
	fmt.Fprintf(&out, "%s — backend %s\n", s.title, httpscheck.SelectedBackend(m.backend))
	fmt.Fprintf(&out, "Mode: %s (d: default, e: explicit)\n", s.mode)
	if s.snapshot {
		out.WriteString("Initially prefilled with a Go default snapshot; selections may have changed.\n")
	}
	if httpscheck.SelectedBackend(m.backend) == httpscheck.BackendOpenSSL {
		out.WriteString("OpenSSL unavailable; supported choices and defaults are unknown.\n")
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
	fmt.Fprintf(&out, ". Filter: %s", s.query)
	if s.searching {
		out.WriteString("_ (Enter/Esc to finish)")
	}
	out.WriteByte('\n')
	for i, choice := range s.visible() {
		cursor, mark, note := " ", " ", ""
		if i == s.cursor {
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
			note += " (unavailable)"
		}
		if s.category == "groups" {
			if reason := m.groupChoiceUnavailable(choice.id); reason != "" {
				note += " (unavailable: " + reason + ")"
			} else if choice.tls13Only && m.groupChoiceInactive(choice.id) {
				note += " (inactive: requires TLS 1.3)"
			}
		}
		fmt.Fprintf(&out, "%s [%s] %s%s\n", cursor, mark, choice.label, note)
	}
	if s.message != "" {
		fmt.Fprintf(&out, "%s\n", s.message)
	}
	out.WriteString("/: search • ↑/↓: move • Space: toggle\nEnter: Apply • Esc: Cancel")
	return out.String()
}
