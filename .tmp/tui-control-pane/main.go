// Throwaway prototype: three terminal layouts for the TLS control-pane workflow.
package main

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"charm.land/bubbles/v2/list"
	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

type configuration struct {
	operation, target, minTLS, maxTLS, ciphers, groups, versions, trust, scenario string
}

type report struct {
	config       configuration
	outcome      string
	observations []string
}

type tickMsg struct{ id int }

type model struct {
	width, height, area, variant, focus, scroll int
	config                                      configuration
	saved                                       *configuration
	active                                      configuration
	result                                      *report
	state, notice, validation, validationField  string
	running, groupsOpen                         bool
	runID, elapsed                              int
	observations                                []string
	inputs                                      map[string]textinput.Model
	spinner                                     spinner.Model
	groups                                      list.Model
}

var layouts = []string{"A: Top tabs", "B: Navigation rail", "C: Status dashboard"}
var areas = []string{"Configuration", "Execution", "Report"}
var groupNames = []string{"default", "X25519", "CurveP256", "CurveP384", "CurveP521", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"}

type groupItem struct {
	name    string
	checked bool
}

func (g groupItem) FilterValue() string { return g.name }
func (g groupItem) Description() string { return "" }
func (g groupItem) Title() string {
	check := " "
	if g.checked {
		check = "x"
	}
	return "[" + check + "] " + g.name
}

func initialModel() model {
	m := model{
		variant: 1,
		config: configuration{
			operation: "HTTPS test", target: "https://example.test/",
			minTLS: "1.2", maxTLS: "1.3", ciphers: "default",
			groups: "default", versions: "1.2,1.3", trust: "System roots",
			scenario: "Success",
		},
		state:   "Ready",
		inputs:  make(map[string]textinput.Model),
		spinner: spinner.New(spinner.WithSpinner(spinner.MiniDot), spinner.WithStyle(ui.title)),
	}
	for field, value := range map[string]string{
		"target": m.config.target, "minTLS": m.config.minTLS, "maxTLS": m.config.maxTLS,
		"ciphers": m.config.ciphers, "versions": m.config.versions,
	} {
		input := textinput.New()
		input.Prompt = ""
		input.SetWidth(30)
		input.SetStyles(ui.input)
		input.SetValue(value)
		m.inputs[field] = input
	}
	return m
}

func (m model) Init() tea.Cmd { return nil }

func nextTick(id int) tea.Cmd {
	return tea.Tick(time.Second, func(time.Time) tea.Msg { return tickMsg{id: id} })
}

func (m model) fields() []string {
	fields := []string{"operation", "target", "minTLS", "maxTLS", "ciphers", "groups"}
	if m.config.operation == "Discovery" {
		fields = append(fields, "versions")
	}
	fields = append(fields, "trust")
	if m.config.operation == "HTTPS test" {
		fields = append(fields, "scenario")
	}
	return append(fields, "start")
}

func (m *model) textField() *string {
	switch m.fields()[m.focus] {
	case "target":
		return &m.config.target
	case "minTLS":
		return &m.config.minTLS
	case "maxTLS":
		return &m.config.maxTLS
	case "ciphers":
		return &m.config.ciphers
	case "versions":
		return &m.config.versions
	default:
		return nil
	}
}

func (m *model) focusField(delta int) {
	n := len(m.fields())
	m.focus = (m.focus + delta + n) % n
	m.scroll = 0
}

func (m *model) syncFocus() tea.Cmd {
	field := m.fields()[m.focus]
	var cmd tea.Cmd
	for name, input := range m.inputs {
		if name == field && m.area == 0 && !m.running && !m.groupsOpen {
			cmd = input.Focus()
		} else {
			input.Blur()
		}
		m.inputs[name] = input
	}
	return cmd
}

func (m *model) syncInputs() {
	values := map[string]string{
		"target": m.config.target, "minTLS": m.config.minTLS, "maxTLS": m.config.maxTLS,
		"ciphers": m.config.ciphers, "versions": m.config.versions,
	}
	for name, value := range values {
		input := m.inputs[name]
		input.SetValue(value)
		m.inputs[name] = input
	}
}

func (m *model) openGroups() tea.Cmd {
	selected := make(map[string]bool)
	for _, name := range strings.Split(m.config.groups, ",") {
		selected[strings.TrimSpace(name)] = true
	}
	items := make([]list.Item, 0, len(groupNames))
	for _, name := range groupNames {
		items = append(items, groupItem{name: name, checked: selected[name]})
	}
	delegate := list.NewDefaultDelegate()
	delegate.ShowDescription = false
	delegate.SetSpacing(0)
	delegate.Styles.SelectedTitle = ui.listSelected
	delegate.Styles.NormalTitle = ui.listNormal
	m.groups = list.New(items, delegate, 48, 10)
	m.groups.SetFilteringEnabled(false)
	m.groups.SetShowTitle(false)
	m.groups.SetShowStatusBar(false)
	m.groups.SetShowPagination(false)
	m.groups.SetShowHelp(false)
	m.groupsOpen = true
	m.scroll = 0
	return m.syncFocus()
}

func (m *model) toggleGroup() {
	selected, ok := m.groups.SelectedItem().(groupItem)
	if !ok {
		return
	}
	selected.checked = !selected.checked
	for i, entry := range m.groups.Items() {
		item := entry.(groupItem)
		switch {
		case item.name == selected.name:
			item.checked = selected.checked
		case selected.checked && (selected.name == "default" || item.name == "default"):
			item.checked = false
		}
		m.groups.SetItem(i, item)
	}
}

func (m *model) applyGroups() {
	var selected []string
	for _, entry := range m.groups.Items() {
		item := entry.(groupItem)
		if item.checked {
			selected = append(selected, item.name)
		}
	}
	if len(selected) == 0 {
		m.config.groups = "none"
	} else {
		m.config.groups = strings.Join(selected, ",")
	}
	m.groupsOpen = false
	m.validation, m.validationField = "", ""
}

func (m *model) switchOperation() {
	if m.config.operation == "HTTPS test" {
		m.config.operation = "Discovery"
	} else {
		m.config.operation = "HTTPS test"
	}
	m.focus = 0
}

func (m *model) start() tea.Cmd {
	if m.running {
		m.notice = "One operation is already running."
		return nil
	}
	u, err := url.Parse(m.config.target)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		m.area, m.focus = 0, 1
		m.validation = "Target: enter a valid https:// URL with a host."
		m.validationField = "target"
		m.notice = "No run started; the previous report is unchanged."
		return m.syncFocus()
	}
	if m.config.minTLS == "" || m.config.maxTLS == "" ||
		(m.config.operation == "Discovery" && m.config.versions == "") {
		m.area, m.focus = 0, 2
		m.validation = "TLS versions: minimum, maximum, and discovery selection are required."
		m.validationField = "minTLS"
		if m.config.minTLS != "" && m.config.maxTLS == "" {
			m.focus, m.validationField = 3, "maxTLS"
		} else if m.config.minTLS != "" && m.config.maxTLS != "" {
			m.focus, m.validationField = 6, "versions"
		}
		m.notice = "No run started; the previous report is unchanged."
		return m.syncFocus()
	}
	if m.config.groups == "none" {
		m.area, m.focus = 0, 5
		m.validation = "Choose default or at least one group."
		m.validationField = "groups"
		m.notice = "No run started; the previous report is unchanged."
		return m.syncFocus()
	}
	m.validation, m.validationField, m.notice = "", "", "Simulated run started; no network request was made."
	m.active = m.config
	m.result = nil
	m.observations = nil
	m.running, m.state, m.area, m.scroll = true, "Running", 1, 0
	m.elapsed = 0
	m.runID++
	if m.config.trust == "Verification disabled" {
		m.config.trust = "System roots"
	}
	return tea.Batch(nextTick(m.runID), m.spinner.Tick, m.syncFocus())
}

func (m *model) finish(outcome string) {
	m.running = false
	m.state = outcome
	m.result = &report{config: m.active, outcome: outcome, observations: append([]string(nil), m.observations...)}
	m.notice = "Simulated report ready. Your current area and focus are unchanged."
}

func (m *model) updateInput(msg tea.Msg) tea.Cmd {
	field := m.fields()[m.focus]
	input, ok := m.inputs[field]
	if !ok {
		return nil
	}
	old := input.Value()
	var cmd tea.Cmd
	input, cmd = input.Update(msg)
	m.inputs[field] = input
	if value := m.textField(); value != nil {
		*value = input.Value()
		if old != *value {
			m.validation, m.validationField = "", ""
		}
	}
	return cmd
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tickMsg:
		if !m.running || msg.id != m.runID {
			return m, nil
		}
		m.elapsed++
		if m.active.operation == "Discovery" {
			switch m.elapsed {
			case 2:
				m.observations = append(m.observations, "ACCEPTED: requested TLS 1.3; negotiated TLS 1.3")
			case 4:
				m.observations = append(m.observations, "REJECTED: requested TLS 1.2 combination")
			case 6:
				m.observations = append(m.observations, "INCONCLUSIVE: handshake timed out")
			case 8:
				m.observations = append(m.observations, "LOCAL LIMITATION: TLS 1.3 cipher restriction unavailable")
			}
			if m.elapsed >= 12 {
				m.finish("Completed")
				return m, m.syncFocus()
			}
		} else if m.elapsed >= 6 {
			if m.active.scenario == "TLS failure" {
				m.finish("Failed")
			} else {
				m.finish("Completed")
			}
			return m, m.syncFocus()
		}
		return m, nextTick(m.runID)
	case spinner.TickMsg:
		if !m.running {
			return m, nil
		}
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd
	case tea.KeyPressMsg:
		if m.groupsOpen {
			switch msg.Keystroke() {
			case "ctrl+c":
				return m, tea.Quit
			case "esc":
				m.groupsOpen = false
				return m, m.syncFocus()
			case "enter":
				m.applyGroups()
				return m, m.syncFocus()
			case "space":
				m.toggleGroup()
				return m, nil
			default:
				var cmd tea.Cmd
				m.groups, cmd = m.groups.Update(msg)
				return m, cmd
			}
		}
		if m.area == 0 && !m.running && m.textField() != nil {
			switch msg.Keystroke() {
			case "ctrl+w", "ctrl+e", "ctrl+v", "ctrl+u", "ctrl+d":
				return m, m.updateInput(msg)
			}
		}
		switch msg.Keystroke() {
		case "ctrl+c":
			return m, tea.Quit
		case "f1", "ctrl+g", "alt+1":
			m.area, m.scroll = 0, 0
			return m, m.syncFocus()
		case "f2", "ctrl+w", "alt+2":
			m.area, m.scroll = 1, 0
			return m, m.syncFocus()
		case "f3", "ctrl+r", "alt+3":
			m.area, m.scroll = 2, 0
			return m, m.syncFocus()
		case "f4":
			m.variant = (m.variant + len(layouts) - 1) % len(layouts)
			return m, nil
		case "f5", "ctrl+v", "alt+v":
			m.variant = (m.variant + 1) % len(layouts)
			return m, nil
		case "ctrl+s":
			return m, m.start()
		case "ctrl+x":
			if m.running && m.active.operation == "Discovery" {
				m.finish("Cancelled")
			} else {
				m.notice = "Only an active discovery can be cancelled in this prototype."
			}
			return m, m.syncFocus()
		case "ctrl+o":
			if m.running {
				m.notice = "Configuration is locked during a run."
			} else {
				saved := m.config
				m.saved = &saved
				m.notice = "SIMULATED save: held in memory only; no file written."
			}
			return m, nil
		case "ctrl+l":
			if m.running {
				m.notice = "Configuration is locked during a run."
			} else if m.saved == nil {
				m.notice = "SIMULATED load: no in-memory configuration has been saved."
			} else {
				m.config = *m.saved
				m.focus = 0
				m.validation, m.validationField = "", ""
				m.syncInputs()
				m.notice = "SIMULATED load: restored in-memory configuration; no file read."
			}
			return m, m.syncFocus()
		case "ctrl+e", "alt+e":
			if m.result == nil {
				m.notice = "SIMULATED export: no report is ready."
			} else {
				m.notice = "SIMULATED export: no file written; production masking is not modeled."
			}
			return m, nil
		}
		if m.area != 0 {
			switch msg.Keystroke() {
			case "down", "pgdown", "ctrl+d":
				m.scroll += 3
			case "up", "pgup", "ctrl+u":
				m.scroll = max(0, m.scroll-3)
			}
			return m, nil
		}
		switch msg.Keystroke() {
		case "tab", "down":
			m.focusField(1)
			return m, m.syncFocus()
		case "shift+tab", "up":
			m.focusField(-1)
			return m, m.syncFocus()
		case "pgdown", "ctrl+d":
			m.scroll += 3
			return m, nil
		case "pgup", "ctrl+u":
			m.scroll = max(0, m.scroll-3)
			return m, nil
		}
		if m.running {
			return m, nil
		}
		field := m.fields()[m.focus]
		if field == "start" && msg.Code == tea.KeyEnter {
			return m, m.start()
		}
		if msg.Code == tea.KeySpace || msg.Code == tea.KeyEnter {
			switch field {
			case "operation":
				m.switchOperation()
				return m, m.syncFocus()
			case "groups":
				return m, m.openGroups()
			case "trust":
				if m.config.trust == "System roots" {
					m.config.trust = "Verification disabled"
				} else {
					m.config.trust = "System roots"
				}
				return m, nil
			case "scenario":
				if m.config.scenario == "Success" {
					m.config.scenario = "TLS failure"
				} else {
					m.config.scenario = "Success"
				}
				return m, nil
			}
		}
		if m.textField() != nil {
			return m, m.updateInput(msg)
		}
	default:
		if m.area == 0 && !m.running && !m.groupsOpen {
			return m, m.updateInput(msg)
		}
	}
	return m, nil
}

func (m model) configLines() ([]string, int) {
	lines := []string{"TEST CONFIGURATION  (SIMULATED)", ""}
	selected := 0
	for i, field := range m.fields() {
		if i == m.focus {
			selected = len(lines)
		}
		marker := "  "
		if i == m.focus {
			marker = "> "
		}
		label, value := "", ""
		switch field {
		case "operation":
			label, value = "Operation", m.config.operation+"  [Space to change]"
		case "target":
			label, value = "HTTPS URL", m.config.target
		case "minTLS":
			label, value = "Min TLS", m.config.minTLS
		case "maxTLS":
			label, value = "Max TLS", m.config.maxTLS
		case "ciphers":
			label, value = "Ciphers", m.config.ciphers
		case "groups":
			label, value = "Groups", m.config.groups+"  [Enter to choose]"
		case "versions":
			label, value = "Discovery versions", m.config.versions
		case "trust":
			label, value = "Trust", m.config.trust+"  [Space to change]"
		case "scenario":
			label, value = "Sample scenario", m.config.scenario+"  [Space to change]"
			if m.config.operation == "Discovery" {
				value = "Mixed observations"
			}
		case "start":
			label = "[ START SELECTED OPERATION ]  Enter or Ctrl+S"
		}
		if field != "start" {
			if input, ok := m.inputs[field]; ok {
				value = input.View()
			}
			lines = append(lines, fmt.Sprintf("%s%-19s %s", marker, label+":", value))
		} else {
			lines = append(lines, marker+label)
		}
		if field == "trust" && m.config.trust == "Verification disabled" {
			lines = append(lines, "  WARNING: endpoint identity will not be verified in the next run.")
		}
		if field == m.validationField && m.validation != "" {
			lines = append(lines, "  VALIDATION ERROR: "+m.validation)
		}
	}
	lines = append(lines, "", "Discovery makes multiple connections; authorize scope and rate.")
	lines = append(lines, "Discovery observations are partial, not a server capability inventory.")
	if m.running {
		lines = append(lines, "Configuration is read-only while the operation is running.")
	}
	return lines, selected
}

func (m model) executionLines() []string {
	lines := []string{"EXECUTION  (SIMULATED)", "", "State: " + m.state}
	if m.running || m.result != nil {
		lines = append(lines, "Operation: "+m.active.operation, "Target: "+m.active.target, "Trust for this run: "+m.active.trust, "Requested groups: "+m.active.groups)
	}
	if m.running {
		lines = append(lines, "", m.spinner.View()+" Running... no network request is being made.")
		if m.active.operation == "Discovery" {
			lines = append(lines, fmt.Sprintf("Simulated observations completed: %d", len(m.observations)), "Ctrl+X cancels discovery and retains completed observations.")
		} else {
			lines = append(lines, "HTTPS cancellation is not modeled.")
		}
	} else if m.result != nil {
		lines = append(lines, "", "Report ready. Open Report to inspect the outcome.")
	} else {
		lines = append(lines, "", "No operation has been started.")
	}
	if m.active.trust == "Verification disabled" {
		lines = append(lines, "", "WARNING: endpoint identity was not verified.")
	}
	return lines
}

func (m model) reportLines() []string {
	if m.result == nil {
		if m.running {
			return []string{"TEST REPORT  (SIMULATED)", "", "Run in progress. No report is ready yet."}
		}
		return []string{"TEST REPORT  (SIMULATED)", "", "No report yet. Start an operation in Configuration."}
	}
	r := m.result
	lines := []string{"TEST REPORT  (SIMULATED)", "", "Outcome: " + r.outcome, "Operation: " + r.config.operation, "Target: " + r.config.target, "Trust: " + r.config.trust, "Requested groups: " + r.config.groups}
	if r.config.trust == "Verification disabled" {
		lines = append(lines, "WARNING: certificate and hostname verification were disabled.")
	}
	if r.config.operation == "HTTPS test" {
		if r.outcome == "Failed" {
			lines = append(lines, "", "Failure stage: TLS handshake", "Sample error: handshake failed.", "HTTP response: unavailable")
		} else {
			lines = append(lines, "", "TLS: connected; negotiated TLS 1.3", "Cipher: TLS_AES_128_GCM_SHA256", "Group: X25519MLKEM768 (illustrative sample)", "HTTP: 200 OK", "Header: content-type: text/plain", "Body: simulated response", "Certificate: example.test (sample only)", "Revocation: not checked")
		}
	} else {
		lines = append(lines, "", "Stop reason: "+r.outcome, "Completed observations:")
		if len(r.observations) == 0 {
			lines = append(lines, "  None completed before cancellation.")
		}
		for _, observation := range r.observations {
			lines = append(lines, "  "+observation)
		}
		lines = append(lines, "", "Partial observations do not prove server-wide non-support.", "Rejected, inconclusive, and local limitation are distinct.")
	}
	return append(lines, "", "Alt+E simulates export; no file is written.")
}

func clip(s string, width int) string {
	if ansi.StringWidth(s) > width {
		return ansi.Truncate(s, width, "~")
	}
	return s + strings.Repeat(" ", max(0, width-ansi.StringWidth(s)))
}

func wrap(s string, width int) []string {
	if s == "" {
		return []string{""}
	}
	return strings.Split(ansi.Wrap(s, width, ""), "\n")
}

var ui = func() struct {
	title, border, active, button, warning, status, listSelected, listNormal lipgloss.Style
	input                                                                    textinput.Styles
} {
	s := struct {
		title, border, active, button, warning, status, listSelected, listNormal lipgloss.Style
		input                                                                    textinput.Styles
	}{
		title:        lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#81d4fa")),
		border:       lipgloss.NewStyle().Foreground(lipgloss.Color("#64b5f6")),
		active:       lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#101820")).Background(lipgloss.Color("#80deea")),
		button:       lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#10251b")).Background(lipgloss.Color("#a5d6a7")),
		warning:      lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#ffb74d")),
		status:       lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#c5e1a5")),
		listSelected: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#101820")).Background(lipgloss.Color("#80deea")),
		listNormal:   lipgloss.NewStyle().Foreground(lipgloss.Color("#dddddd")),
		input:        textinput.DefaultDarkStyles(),
	}
	s.input.Cursor.Color = lipgloss.Color("#80deea")
	s.input.Cursor.Blink = true
	return s
}()

func styleBody(line string, width int) string {
	text := clip(line, width)
	switch {
	case strings.HasPrefix(line, "> [ START"), strings.HasPrefix(line, "  [ START"):
		return ui.button.Render(text)
	case strings.HasPrefix(line, "> "):
		return ui.active.Render(text)
	case strings.Contains(line, "WARNING"), strings.Contains(line, "ERROR"):
		return ui.warning.Render(text)
	case strings.HasPrefix(line, "TEST "), strings.HasPrefix(line, "EXECUTION "):
		return ui.title.Render(text)
	default:
		return text
	}
}

func (m model) View() tea.View {
	if m.width < 80 || m.height < 25 {
		return tea.NewView(fmt.Sprintf("PROTOTYPE: resize terminal to at least 80x25 (now %dx%d). Ctrl+C quits.", m.width, m.height))
	}
	bodyWidth := m.width
	if m.variant == 1 {
		bodyWidth -= 21
	} else if m.variant == 2 {
		bodyWidth -= 26
	}
	var body []string
	selected := 0
	if m.groupsOpen {
		body = []string{"SELECT GROUPS", "Up/Down: move  Space: toggle  Enter: apply  Esc: cancel", ""}
		body = append(body, strings.Split(m.groups.View(), "\n")...)
	} else {
		switch m.area {
		case 0:
			body, selected = m.configLines()
		case 1:
			body = m.executionLines()
		case 2:
			body = m.reportLines()
		}
	}
	var wrapped []string
	selectedLine := selected
	for i, line := range body {
		if m.area == 0 && i == selectedLine {
			selected = len(wrapped)
		}
		wrapped = append(wrapped, wrap(line, bodyWidth)...)
	}
	body = wrapped
	bodyHeight := m.height - 8
	if m.variant == 1 {
		bodyHeight -= 2
	}
	scroll := m.scroll
	if m.area == 0 {
		scroll = max(scroll, selected-bodyHeight+2)
	}
	scroll = min(scroll, max(0, len(body)-bodyHeight))
	visible := make([]string, bodyHeight)
	for i := range visible {
		if scroll+i < len(body) {
			visible[i] = body[scroll+i]
		}
	}
	var screen []string
	screen = append(screen, ui.title.Render("TLS TEST / CONTROL PANE  --  THROWAWAY PROTOTYPE / NO NETWORK"))
	switch m.variant {
	case 0:
		screen = append(screen, fmt.Sprintf("[F1 %s%s]  [F2 %s%s]  [F3 %s%s]", areas[0], selectedMark(m.area == 0), areas[1], selectedMark(m.area == 1), areas[2], selectedMark(m.area == 2)))
	case 1:
		screen = append(screen, "NAVIGATION RAIL  |  Focus and operation remain visible while switching")
	case 2:
		screen = append(screen, fmt.Sprintf("WORKSPACE: %s  |  F1 Configuration  F2 Execution  F3 Report", areas[m.area]))
	}
	state := m.state
	if m.running {
		state = m.spinner.View() + " " + state
	}
	screen = append(screen, ui.status.Render(clip(fmt.Sprintf("STATUS: %s | %s | report: %s | target: %s", m.statusOperation(), state, m.reportState(), m.statusTarget()), m.width)))
	screen = append(screen, ui.border.Render(strings.Repeat("-", min(m.width, 100))))
	if m.variant == 1 {
		for i := 0; i < bodyHeight+2; i++ {
			rail := []string{"", "NAVIGATION", "", "F1 Configure", "F2 Execution", "F3 Report", "", "CURRENT", areas[m.area], "", "STATE", m.state}
			var left string
			switch i {
			case 0:
				left = "┌" + strings.Repeat("─", 16) + "┐"
			case bodyHeight + 1:
				left = "└" + strings.Repeat("─", 16) + "┘"
			default:
				label := ""
				if i < len(rail) {
					label = rail[i]
				}
				if i >= 3 && i <= 5 {
					if i == 3+m.area {
						label = "> " + label
					} else {
						label = "  " + label
					}
				}
				left = "│" + clip(label, 16) + "│"
			}
			if i == 3+m.area {
				left = ui.active.Render(left)
			} else {
				left = ui.border.Render(left)
			}
			var content string
			switch i {
			case 0:
				content = ui.border.Render("┌" + strings.Repeat("─", bodyWidth) + "┐")
			case bodyHeight + 1:
				content = ui.border.Render("└" + strings.Repeat("─", bodyWidth) + "┘")
			default:
				content = ui.border.Render("│") + styleBody(visible[i-1], bodyWidth) + ui.border.Render("│")
			}
			screen = append(screen, left+" "+content)
		}
	} else {
		for i, line := range visible {
			switch m.variant {
			case 2:
				dashboard := []string{" RUN SNAPSHOT", "", " " + m.statusOperation(), " " + m.state, "", " Report: " + m.reportState(), "", " Trust:", " " + m.statusTrust(), "", " No real I/O"}
				right := ""
				if i < len(dashboard) {
					right = dashboard[i]
				}
				screen = append(screen, styleBody(line, bodyWidth)+ui.border.Render(" │")+ui.status.Render(clip(right, 24)))
			default:
				screen = append(screen, styleBody(line, bodyWidth))
			}
		}
	}
	screen = append(screen, clip("NOTICE: "+m.notice, m.width))
	screen = append(screen, clip("F1/2/3 or Alt+1/2/3: areas | Tab/Up/Down: focus | Space: select | Ctrl+S start", m.width))
	screen = append(screen, clip("Ctrl+X: cancel | Ctrl+O/L: save/load | Alt+E: export | PgUp/PgDn: scroll", m.width))
	screen = append(screen, clip("F4 < "+layouts[m.variant]+" > F5 (Alt+V) | Ctrl+C: quit", m.width))
	view := tea.NewView(strings.Join(screen, "\n"))
	view.AltScreen = true
	return view
}

func selectedMark(selected bool) string {
	if selected {
		return " *"
	}
	return ""
}

func (m model) statusOperation() string {
	if m.running || m.result != nil {
		return m.active.operation
	}
	return m.config.operation
}

func (m model) statusTarget() string {
	if m.running || m.result != nil {
		return m.active.target
	}
	return m.config.target
}

func (m model) statusTrust() string {
	if m.running || m.result != nil {
		return m.active.trust
	}
	return m.config.trust
}

func (m model) reportState() string {
	if m.result != nil {
		return "ready"
	}
	if m.running {
		return "pending"
	}
	return "none"
}

func main() {
	if _, err := tea.NewProgram(initialModel()).Run(); err != nil {
		fmt.Fprintln(os.Stderr, "prototype:", err)
		os.Exit(1)
	}
}
