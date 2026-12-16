// Throwaway prototype: three terminal layouts for the TLS control-pane workflow.
package main

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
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
	width, height, area, variant, focus, cursor, scroll int
	config                                              configuration
	saved                                               *configuration
	active                                              configuration
	result                                              *report
	state, notice, validation, validationField          string
	running                                             bool
	runID, elapsed                                      int
	observations                                        []string
}

var layouts = []string{"A: Top tabs", "B: Navigation rail", "C: Status dashboard"}
var areas = []string{"Configuration", "Execution", "Report"}

func initialModel() model {
	return model{
		variant: 1,
		config: configuration{
			operation: "HTTPS test", target: "https://example.test/",
			minTLS: "1.2", maxTLS: "1.3", ciphers: "default",
			groups: "default", versions: "1.2,1.3", trust: "System roots",
			scenario: "Success",
		},
		state: "Ready",
	}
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
	case "groups":
		return &m.config.groups
	case "versions":
		return &m.config.versions
	default:
		return nil
	}
}

func (m *model) focusField(delta int) {
	n := len(m.fields())
	m.focus = (m.focus + delta + n) % n
	m.cursor, m.scroll = 0, 0
	if value := m.textField(); value != nil {
		m.cursor = utf8.RuneCountInString(*value)
	}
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
		return nil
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
		return nil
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
	return nextTick(m.runID)
}

func (m *model) finish(outcome string) {
	m.running = false
	m.state = outcome
	m.result = &report{config: m.active, outcome: outcome, observations: append([]string(nil), m.observations...)}
	m.notice = "Simulated report ready. Your current area and focus are unchanged."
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
				return m, nil
			}
		} else if m.elapsed >= 6 {
			if m.active.scenario == "TLS failure" {
				m.finish("Failed")
			} else {
				m.finish("Completed")
			}
			return m, nil
		}
		return m, nextTick(m.runID)
	case tea.KeyPressMsg:
		switch msg.Keystroke() {
		case "ctrl+c":
			return m, tea.Quit
		case "f1", "ctrl+g":
			m.area, m.scroll = 0, 0
			return m, nil
		case "f2", "ctrl+w":
			m.area, m.scroll = 1, 0
			return m, nil
		case "f3", "ctrl+r":
			m.area, m.scroll = 2, 0
			return m, nil
		case "f4":
			m.variant = (m.variant + len(layouts) - 1) % len(layouts)
			return m, nil
		case "f5", "ctrl+v":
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
			return m, nil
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
				m.focus, m.cursor = 0, 0
				m.validation, m.validationField = "", ""
				m.notice = "SIMULATED load: restored in-memory configuration; no file read."
			}
			return m, nil
		case "ctrl+e":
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
		case "tab":
			m.focusField(1)
			return m, nil
		case "shift+tab":
			m.focusField(-1)
			return m, nil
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
				return m, nil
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
		if value := m.textField(); value != nil {
			runes := []rune(*value)
			m.cursor = min(m.cursor, len(runes))
			switch msg.Keystroke() {
			case "left":
				m.cursor = max(0, m.cursor-1)
			case "right":
				m.cursor = min(len(runes), m.cursor+1)
			case "home":
				m.cursor = 0
			case "end":
				m.cursor = len(runes)
			case "backspace":
				if m.cursor > 0 {
					runes = append(runes[:m.cursor-1], runes[m.cursor:]...)
					m.cursor--
				}
			case "delete":
				if m.cursor < len(runes) {
					runes = append(runes[:m.cursor], runes[m.cursor+1:]...)
				}
			default:
				if msg.Text != "" && msg.Mod&tea.ModCtrl == 0 {
					insert := []rune(msg.Text)
					runes = append(runes[:m.cursor], append(insert, runes[m.cursor:]...)...)
					m.cursor += len(insert)
				}
			}
			*value = string(runes)
			m.validation, m.validationField = "", ""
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
			label, value = "Groups", m.config.groups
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
			if i == m.focus && m.textField() != nil && !m.running {
				runes := []rune(value)
				at := min(m.cursor, len(runes))
				value = string(runes[:at]) + "|" + string(runes[at:])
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
		lines = append(lines, "Operation: "+m.active.operation, "Target: "+m.active.target, "Trust for this run: "+m.active.trust)
	}
	if m.running {
		lines = append(lines, "", "Running... no network request is being made.")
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
	lines := []string{"TEST REPORT  (SIMULATED)", "", "Outcome: " + r.outcome, "Operation: " + r.config.operation, "Target: " + r.config.target, "Trust: " + r.config.trust}
	if r.config.trust == "Verification disabled" {
		lines = append(lines, "WARNING: certificate and hostname verification were disabled.")
	}
	if r.config.operation == "HTTPS test" {
		if r.outcome == "Failed" {
			lines = append(lines, "", "Failure stage: TLS handshake", "Sample error: handshake failed.", "HTTP response: unavailable")
		} else {
			lines = append(lines, "", "TLS: connected; negotiated TLS 1.3", "Cipher: TLS_AES_128_GCM_SHA256", "Group: X25519MLKEM768", "HTTP: 200 OK", "Header: content-type: text/plain", "Body: simulated response", "Certificate: example.test (sample only)", "Revocation: not checked")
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
	return append(lines, "", "Ctrl+E simulates export; no file is written.")
}

func clip(s string, width int) string {
	r := []rune(s)
	if len(r) > width {
		return string(r[:max(0, width-1)]) + "~"
	}
	return s + strings.Repeat(" ", max(0, width-len(r)))
}

func wrap(s string, width int) []string {
	r := []rune(s)
	if len(r) == 0 {
		return []string{""}
	}
	var result []string
	for len(r) > width {
		end := width
		for i := width - 1; i > 0; i-- {
			if r[i] == ' ' {
				end = i
				break
			}
		}
		result = append(result, string(r[:end]))
		r = []rune(strings.TrimLeft(string(r[end:]), " "))
	}
	return append(result, string(r))
}

var (
	titleStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#81d4fa"))
	borderStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("#64b5f6"))
	activeStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#101820")).Background(lipgloss.Color("#80deea"))
	buttonStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#10251b")).Background(lipgloss.Color("#a5d6a7"))
	warningStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#ffb74d"))
	statusStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#c5e1a5"))
)

func styleBody(line string, width int) string {
	text := clip(line, width)
	switch {
	case strings.HasPrefix(line, "> [ START"), strings.HasPrefix(line, "  [ START"):
		return buttonStyle.Render(text)
	case strings.HasPrefix(line, "> "):
		return activeStyle.Render(text)
	case strings.Contains(line, "WARNING"), strings.Contains(line, "ERROR"):
		return warningStyle.Render(text)
	case strings.HasPrefix(line, "TEST "), strings.HasPrefix(line, "EXECUTION "):
		return titleStyle.Render(text)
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
	switch m.area {
	case 0:
		body, selected = m.configLines()
	case 1:
		body = m.executionLines()
	case 2:
		body = m.reportLines()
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
	screen = append(screen, titleStyle.Render("TLS TEST / CONTROL PANE  --  THROWAWAY PROTOTYPE / NO NETWORK"))
	switch m.variant {
	case 0:
		screen = append(screen, fmt.Sprintf("[F1 %s%s]  [F2 %s%s]  [F3 %s%s]", areas[0], selectedMark(m.area == 0), areas[1], selectedMark(m.area == 1), areas[2], selectedMark(m.area == 2)))
	case 1:
		screen = append(screen, "NAVIGATION RAIL  |  Focus and operation remain visible while switching")
	case 2:
		screen = append(screen, fmt.Sprintf("WORKSPACE: %s  |  F1 Configuration  F2 Execution  F3 Report", areas[m.area]))
	}
	screen = append(screen, statusStyle.Render(clip(fmt.Sprintf("STATUS: %s | %s | report: %s | target: %s", m.statusOperation(), m.state, m.reportState(), m.statusTarget()), m.width)))
	screen = append(screen, borderStyle.Render(strings.Repeat("-", min(m.width, 100))))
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
				left = activeStyle.Render(left)
			} else {
				left = borderStyle.Render(left)
			}
			var content string
			switch i {
			case 0:
				content = borderStyle.Render("┌" + strings.Repeat("─", bodyWidth) + "┐")
			case bodyHeight + 1:
				content = borderStyle.Render("└" + strings.Repeat("─", bodyWidth) + "┘")
			default:
				content = borderStyle.Render("│") + styleBody(visible[i-1], bodyWidth) + borderStyle.Render("│")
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
				screen = append(screen, styleBody(line, bodyWidth)+borderStyle.Render(" │")+statusStyle.Render(clip(right, 24)))
			default:
				screen = append(screen, styleBody(line, bodyWidth))
			}
		}
	}
	screen = append(screen, clip("NOTICE: "+m.notice, m.width))
	screen = append(screen, clip("F1/2/3 or Ctrl+G/W/R: areas | Tab: focus | Space: select | Ctrl+S: start", m.width))
	screen = append(screen, clip("Ctrl+X: cancel | Ctrl+O/L/E: simulated save/load/export | PgUp/PgDn: scroll", m.width))
	screen = append(screen, clip("F4 < "+layouts[m.variant]+" > F5 (Ctrl+V) | Ctrl+C: quit", m.width))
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
