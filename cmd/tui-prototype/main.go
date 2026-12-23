// Throwaway interaction prototype. No network, configuration, or export I/O.
package main

import (
	"flag"
	"fmt"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/glamour/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

type offer struct {
	name, mode string
	values     []string
	snapshot   bool
}

type configuration struct {
	operation, backend, target, trust, ca, path string
	legacy, insecure, hybrid                    bool
	offers                                      []offer
}

func defaults() configuration {
	return configuration{
		operation: "HTTPS test", backend: "Go", target: "https://example.test/",
		trust: "System", path: "/demo/config.json",
		offers: []offer{
			{name: "TLS versions", mode: "Default"},
			{name: "Cipher suites <=1.2", mode: "Default"},
			{name: "TLS 1.3 suites", mode: "Default"},
			{name: "Groups", mode: "Default"},
			{name: "Signature schemes", mode: "Default"},
		},
	}
}

func clone(c configuration) configuration {
	c.offers = slices.Clone(c.offers)
	for i := range c.offers {
		c.offers[i].values = slices.Clone(c.offers[i].values)
	}
	return c
}

type option struct{ name, description string }

var catalogs = [][]option{
	{{"TLS 1.2", "Widely supported version; execution support depends on backend."}, {"TLS 1.3", "Current protocol version; separate suite controls."}, {"TLS 1.1", "Legacy option; requires the existing legacy policy opt-in."}, {"TLS 1.0", "Legacy option; requires the existing legacy policy opt-in."}},
	{{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "Illustrative TLS <=1.2 suite."}, {"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "Illustrative TLS <=1.2 suite."}, {"TLS_RSA_WITH_AES_128_CBC_SHA", "Legacy example; existing policy restrictions still apply."}},
	{{"TLS_AES_128_GCM_SHA256", "TLS 1.3 suite; explicit offers unavailable on the current Go path."}, {"TLS_AES_256_GCM_SHA384", "TLS 1.3 suite; selection can be retained without execution support."}, {"TLS_CHACHA20_POLY1305_SHA256", "TLS 1.3 suite; backend defaults may not be enumerable."}},
	{{"X25519", "Illustrative group; the fixture is not a capability probe."}, {"P-256", "Illustrative classical group."}, {"X25519MLKEM768", "Illustrative hybrid group; local/backend support is separate."}},
	{{"rsa_pss_rsae_sha256", "Illustrative scheme; Go cannot constrain the advertised offer."}, {"ecdsa_secp256r1_sha256", "Illustrative scheme; retained selections are not execution support."}, {"ed25519", "Illustrative scheme; backend/local restrictions are explained separately."}},
}

type row struct {
	id, text string
	kind     string
}

type panel struct {
	focus  string
	offset int
}

type dialog struct {
	kind, title, action, control string
	input                        textinput.Model
	options                      []option
	chosen                       []string
	offerIndex                   int
	index, scroll                int
	editing                      bool
	query, headers               bool
	message                      string
}

type section struct {
	title, body string
	collapsed   bool
}

type report struct {
	outcome, operation, backend, target string
	sections                            []section
}

type tick struct{ run int }
type finish struct {
	run     int
	outcome string
}

type model struct {
	width, height, forcedWidth, forcedHeight int
	tab, tabHeading                          int
	panels                                   [3]panel
	config, saved, snapshot                  configuration
	dirty                                    bool
	state, notice, lastKey, scenario         string
	run, completed, elapsed                  int
	started                                  time.Time
	logs                                     []string
	discarded, unread                        int
	follow, quitting, noColor                bool
	result                                   *report
	dialog                                   *dialog
	spin                                     spinner.Model
	search                                   string
	match, matchCount                        int
	matchRows                                []int
	files                                    map[string]configuration
	exports                                  map[string]string
	renderCache                              map[string]string
	inputs                                   map[string]textinput.Model
}

func initial() *model {
	c := defaults()
	m := &model{
		width: 100, height: 32, config: c, saved: clone(c), state: "Idle", follow: true,
		panels:      [3]panel{{focus: "target"}, {focus: "cancel"}, {focus: "search"}},
		spin:        spinner.New(spinner.WithSpinner(spinner.Line)),
		files:       map[string]configuration{"/demo/config.json": clone(c)},
		exports:     map[string]string{"/demo/report.md": "Existing simulated file"},
		renderCache: make(map[string]string),
		notice:      "F5 opens guided scenarios. All files and runs exist only in memory.",
	}
	m.syncInputs()
	return m
}

func (m *model) Init() tea.Cmd {
	if m.scenario != "" {
		return tea.Batch(m.spin.Tick, m.preset(m.scenario))
	}
	return m.spin.Tick
}
func (m *model) running() bool { return m.state == "Running" || m.state == "Cancelling" }
func (m *model) size() (int, int) {
	w, h := m.width, m.height
	if m.forcedWidth > 0 {
		w, h = min(w, m.forcedWidth), min(h, m.forcedHeight)
	}
	return max(1, w), max(1, h)
}

func (m *model) bodyHeight() int {
	_, h := m.size()
	return max(1, h-9)
}

func (m *model) boxStyle(focused bool) lipgloss.Style {
	style := lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).Padding(0, 1)
	if !m.noColor {
		style = style.BorderForeground(lipgloss.Color("#7c93b5")).
			Foreground(lipgloss.Color("#dce6f2"))
	}
	if focused {
		style = style.Bold(true)
		if !m.noColor {
			style = style.BorderForeground(lipgloss.Color("#67e8f9")).
				Foreground(lipgloss.Color("#67e8f9"))
		}
	}
	return style
}

func (m *model) buttonStyle(id string, focused bool) lipgloss.Style {
	style := m.boxStyle(false)
	if !m.noColor {
		if id == "start" {
			style = style.Bold(true).
				Foreground(lipgloss.Color("#67e8f9")).BorderForeground(lipgloss.Color("#67e8f9"))
		} else if id == "cancel" {
			style = style.Foreground(lipgloss.Color("#fca5a5")).
				BorderForeground(lipgloss.Color("#f87171"))
		}
	}
	if focused {
		style = style.Bold(true)
		if !m.noColor && id != "start" {
			style = style.BorderForeground(lipgloss.Color("#67e8f9")).
				Foreground(lipgloss.Color("#a5f3fc"))
		}
	}
	return style
}

func (m *model) field(label, value string, input bool) string {
	style := lipgloss.NewStyle().Padding(0, 1)
	if input {
		w, _ := m.size()
		style = style.Width(max(12, w-24))
	}
	if !m.noColor {
		style = style.Foreground(lipgloss.Color("#edf5ff"))
	}
	if !input {
		value += "  v"
	}
	return m.style(fmt.Sprintf("%-14s", label), "muted") + style.Render(value)
}

func (m *model) modeLabel(o offer) string {
	label := fmt.Sprintf("%-23s", o.name)
	for _, mode := range []string{"Default", "Explicit"} {
		text := " " + mode + " "
		style := lipgloss.NewStyle()
		if mode == o.mode {
			text = "[" + mode + "]"
			style = style.Bold(true)
			if !m.noColor {
				style = style.Foreground(lipgloss.Color("#67e8f9"))
			}
		} else if !m.noColor {
			style = style.Foreground(lipgloss.Color("#8196b1"))
		}
		label += style.Render(text) + " "
	}
	return label
}

func (m *model) style(s string, kind string) string {
	st := lipgloss.NewStyle()
	if !m.noColor {
		palette := map[string]string{"accent": "#67e8f9", "muted": "#91a4bc", "error": "#fca5a5", "good": "#6ee7b7", "warning": "#fcd88d"}
		if c, ok := palette[kind]; ok {
			st = st.Foreground(lipgloss.Color(c))
		}
	}
	if kind == "accent" {
		st = st.Bold(true)
	}
	return st.Render(s)
}

func info(text string) row { return row{text: text} }
func action(id, text string) row {
	kind := ""
	switch id {
	case "ca", "save", "load", "start", "cancel", "complete", "follow",
		"search", "next", "previous", "clear", "export", "apply", "cancelDialog":
		kind = "button"
	}
	if strings.HasPrefix(id, "edit:") {
		kind = "button"
	}
	return row{id: id, text: text, kind: kind}
}
func heading(text string) row { return row{text: text, kind: "heading"} }
func mark(b bool) string {
	if b {
		return "[x]"
	}
	return "[ ]"
}
func (m *model) syncInputs() {
	m.inputs = map[string]textinput.Model{
		"target": newInput(m.config.target), "path": newInput(m.config.path),
	}
	m.focusInputs()
}

func (m *model) focusInputs() {
	for id, input := range m.inputs {
		if m.tab == 0 && m.panels[0].focus == id && !m.running() {
			input.Focus()
		} else {
			input.Blur()
		}
		m.inputs[id] = input
	}
}

func (m *model) inputView(id, fallback string) string {
	input := m.inputs[id]
	w, _ := m.size()
	input.SetWidth(max(10, w-26))
	m.inputs[id] = input
	if m.panels[0].focus == id && !m.running() && m.dialog == nil {
		return input.View()
	}
	return ansi.Truncate(fallback, max(10, w-26), "...")
}

func (m *model) log(message string) {
	m.logs = append(m.logs, time.Now().Format("15:04:05")+" "+message)
	if len(m.logs) > 1000 {
		m.logs = m.logs[1:]
		m.discarded++
	}
	if !m.follow {
		m.unread++
	}
}

func (m *model) offerStatus(i int) string {
	o := m.config.offers[i]
	if o.mode == "Default" {
		if len(o.values) > 0 {
			return fmt.Sprintf("Backend default; %d explicit choices retained, inactive.", len(o.values))
		}
		return "Backend chooses parameters. This does not mean all options."
	}
	if len(o.values) == 0 {
		return "INCOMPLETE: Choose explicit values. No fallback to Default."
	}
	if m.config.backend == "OpenSSL" || i >= 2 {
		return "UNAVAILABLE for execution in this illustrative backend fixture; choices retained."
	}
	if i == 1 && m.config.offers[0].mode == "Explicit" && !slices.Contains(m.config.offers[0].values, "TLS 1.2") {
		return "INACTIVE: selected version offer excludes TLS <=1.2; choices retained."
	}
	if o.snapshot {
		return "EXPLICIT SNAPSHOT: initial known defaults; no longer backend-default mode."
	}
	return "ACTIVE explicit offer (fixture; not a real capability check)."
}

func (m *model) configRows() []row {
	c := m.config
	r := []row{heading("Test / target"), action("operation", m.field("Operation", c.operation, false)), action("backend", m.field("Backend", c.backend, false)),
		action("target", m.field("HTTPS URL", m.inputView("target", c.target), true)), heading("Trust"), action("trust", m.field("Trust policy", c.trust, false))}
	ca := c.ca
	if ca == "" {
		ca = "No custom CA material"
	}
	r = append(r, info(m.style(fmt.Sprintf("%-15s", "CA source"), "muted")+ca), action("ca", "Replace CA from file"))
	if c.trust == "System" || c.trust == "Unverified" {
		r = append(r, info("INACTIVE: current trust policy does not use custom CA material."))
	}
	r = append(r, heading("TLS offers"))
	for i, o := range c.offers {
		r = append(r, action(fmt.Sprintf("mode:%d", i), m.modeLabel(o)),
			action(fmt.Sprintf("edit:%d", i), fmt.Sprintf("Edit selections (%d)", len(o.values))))
		if len(o.values) > 0 {
			r = append(r, info("Selected: "+strings.Join(o.values, ", ")))
		}
		r = append(r, info(m.offerStatus(i)))
	}
	r = append(r, heading("Policy options"),
		action("legacy", mark(c.legacy)+" Allow legacy versions"),
		action("insecure", mark(c.insecure)+" Allow insecure suites"),
		action("hybrid", mark(c.hybrid)+" Disable hybrid groups"),
		info("CURRENT RULES: some suite checks use the legacy opt-in; toggles are stored separately. No policy-engine fix is simulated."),
		heading("Configuration / actions"),
		action("path", m.field("File", m.inputView("path", c.path), true)), action("save", "Save configuration"), action("load", "Load configuration"), action("start", "Start run"),
		info("Discovery limits (read-only): 32 attempts; 30s overall; 5s/attempt."),
		info("Compatibility: imported range/discovery constraints use existing normalization; internal flags are not editable."))
	return r
}

func (m *model) executionRows() []row {
	activity := ""
	if m.running() {
		activity = m.spin.View() + " "
	}
	r := []row{heading(activity + "Execution"),
		info(fmt.Sprintf("Run %d | Elapsed %ds | Scenario: %s", m.run, m.elapsed, m.scenario))}
	if m.run > 0 {
		r = append(r, info("Snapshot: "+m.snapshot.operation+" / "+m.snapshot.backend+" / "+m.snapshot.target))
	}
	if m.snapshot.operation == "Server capability discovery" && m.run > 0 {
		r = append(r, info(fmt.Sprintf("Attempted %d / Completed %d / Planned 8 (SIMULATED counts)", min(8, m.completed+1), m.completed)),
			info("Configured engine limits: 32 attempts; 30s overall; 5s/attempt."))
	} else {
		r = append(r, info("HTTPS activity is indeterminate: no live stage events are available."))
	}
	if m.running() {
		r = append(r, action("cancel", "Cancel run [Ctrl+X]"), action("complete", "SIMULATION: deliver terminal result now [F8]"))
	}
	r = append(r, heading("Diagnostic events"),
		action("follow", fmt.Sprintf("Follow latest: %v | Unread %d | Discarded %d", m.follow, m.unread, m.discarded)),
		info("Events only. No raw traffic, query/header values, body contents, or CA material."))
	for _, line := range m.logs {
		r = append(r, info(line))
	}
	if len(m.logs) == 0 {
		r = append(r, info("No run yet. Start from Config, or use F5 guided scenarios."))
	}
	return r
}

func (m *model) markdown(s string, width int) string {
	if m.noColor || m.search != "" {
		return ansi.Wrap(s, width, "")
	}
	key := fmt.Sprintf("%d:%s", width, s)
	if text, ok := m.renderCache[key]; ok {
		return text
	}
	renderer, err := glamour.NewTermRenderer(glamour.WithStandardStyle("dark"), glamour.WithWordWrap(width))
	if err != nil {
		return ansi.Wrap(s, width, "")
	}
	text, err := renderer.Render(s)
	if err != nil {
		return ansi.Wrap(s, width, "")
	}
	text = strings.Trim(text, "\n")
	m.renderCache[key] = text
	return text
}

func (m *model) reportRows(width int) []row {
	m.matchRows = nil
	m.matchCount = 0
	r := []row{heading("Test report")}
	if m.result == nil {
		if m.running() {
			return append(r, info("Current run is pending. Actual report details appear on its terminal result."))
		}
		return append(r, info("No report yet. Start a simulated run or select F5 > Long report."))
	}
	r = append(r, info("Outcome: "+m.result.outcome+" (SIMULATED; not a server assessment)"),
		action("search", "Search [/]: "+m.search),
		action("next", "Next match"), action("previous", "Previous match"), action("clear", "Clear search"),
		action("export", "Export complete Markdown report"),
		info("Glamour display; searching uses a plain-text view. Export is unchanged."))
	for i, s := range m.result.sections {
		if m.search != "" && strings.Contains(strings.ToLower(s.title+"\n"+s.body), strings.ToLower(m.search)) {
			s.collapsed = false
		}
		state := "[-]"
		if s.collapsed {
			state = "[+]"
		}
		r = append(r, action(fmt.Sprintf("section:%d", i), state+" "+s.title))
		if s.collapsed {
			continue
		}
		if m.search == "" {
			r = append(r, row{text: m.markdown(s.body, width), kind: "rendered"})
			continue
		}
		for _, raw := range strings.Split(s.title+"\n"+s.body, "\n") {
			lower, needle := strings.ToLower(raw), strings.ToLower(m.search)
			styled, pos := "", 0
			for {
				at := strings.Index(lower[pos:], needle)
				if at < 0 {
					styled += raw[pos:]
					break
				}
				at += pos
				m.matchRows = append(m.matchRows, len(r))
				m.matchCount++
				styled += raw[pos:at] + m.style("["+raw[at:at+len(needle)]+"]", "accent")
				pos = at + len(needle)
			}
			r = append(r, info(styled))
		}
	}
	if m.search != "" {
		if m.matchCount == 0 {
			r = append(r, info("No matches."))
		} else {
			m.match = min(m.match, m.matchCount-1)
			r = append(r, info(fmt.Sprintf("Match %d/%d - Next/Previous are focusable actions.", m.match+1, m.matchCount)))
		}
	}
	return r
}

func (m *model) rows() []row {
	switch m.tab {
	case 0:
		return m.configRows()
	case 1:
		return m.executionRows()
	default:
		w, _ := m.size()
		return m.reportRows(max(10, w-6))
	}
}

type hit struct {
	start, end int
	id         string
}

type line struct {
	text, id string
	hits     []hit
}

func (l line) hasID(id string) bool {
	if l.id == id {
		return true
	}
	for _, h := range l.hits {
		if h.id == id {
			return true
		}
	}
	return false
}

func (l line) idAt(x int) string {
	for _, h := range l.hits {
		if x >= h.start && x < h.end {
			return h.id
		}
	}
	return l.id
}

func (m *model) layout(rows []row) []line {
	w, _ := m.size()
	w -= 4
	var lines []line
	for at := 0; at < len(rows); at++ {
		r := rows[at]
		focused := r.id != "" && r.id == m.panels[m.tab].focus && m.dialog == nil
		if m.dialog != nil && m.dialog.kind == "multi" {
			d := m.dialog
			focused = d.control == "filter" && r.id == "filter" ||
				d.control == "list" && r.id == fmt.Sprintf("dialog:%d", d.index)
		}
		if r.kind == "heading" {
			if len(lines) > 0 {
				lines = append(lines, line{})
			}
			style := lipgloss.NewStyle().Bold(true).Width(w - 2).
				BorderStyle(lipgloss.NormalBorder()).BorderBottom(true)
			if !m.noColor {
				style = style.Foreground(lipgloss.Color("#dce6f2")).BorderForeground(lipgloss.Color("#7c93b5"))
			}
			for _, text := range strings.Split(style.Render(r.text), "\n") {
				lines = append(lines, line{text: "  " + text})
			}
			continue
		}
		if r.kind == "button" {
			var boxes []string
			var hits []hit
			x := 2
			for next := at; next < len(rows) && rows[next].kind == "button"; next++ {
				button := rows[next]
				width := min(w-2, max(14, ansi.StringWidth(button.text)+6))
				if len(boxes) > 0 && x+width > w {
					break
				}
				active := button.id == m.panels[m.tab].focus && m.dialog == nil
				if m.dialog != nil {
					active = button.id == fmt.Sprintf("dialog:%d", m.dialog.index)
					if m.dialog.kind == "multi" {
						active = button.id == "apply" && m.dialog.control == "apply" ||
							button.id == "cancelDialog" && m.dialog.control == "cancel"
					}
				}
				label := "  " + button.text
				if active {
					label = "> " + button.text
				}
				boxes = append(boxes, m.buttonStyle(button.id, active).Width(width).Render(label))
				hits = append(hits, hit{x, x + width, button.id})
				x += width + 1
				at = next
			}
			var joined []string
			for i, box := range boxes {
				if i > 0 {
					joined = append(joined, " ")
				}
				joined = append(joined, box)
			}
			for _, part := range strings.Split(lipgloss.JoinHorizontal(lipgloss.Top, joined...), "\n") {
				lines = append(lines, line{text: "  " + part, hits: hits})
			}
			continue
		}
		prefix := "  "
		if r.id != "" {
			if focused && m.dialog == nil {
				prefix = "> "
			}
		}
		text := r.text
		if r.kind != "rendered" {
			kind := r.kind
			if r.id == "" && kind == "" {
				kind = "muted"
				if strings.HasPrefix(text, "INCOMPLETE") || strings.HasPrefix(text, "UNAVAILABLE") {
					kind = "warning"
				}
			}
			text = m.style(text, kind)
		}
		wrapped := strings.Split(ansi.Wrap(text, max(5, w-len(prefix)), ""), "\n")
		for i, part := range wrapped {
			p := strings.Repeat(" ", len(prefix))
			if i == 0 {
				p = prefix
			}
			if focused {
				part = m.style(part, "accent")
			}
			lines = append(lines, line{text: p + part, id: r.id})
		}
	}
	return lines
}

func (m *model) focusVisible() {
	lines := m.layout(m.rows())
	p := &m.panels[m.tab]
	for i, line := range lines {
		if p.focus != "" && line.hasID(p.focus) {
			end := i
			for end+1 < len(lines) && lines[end+1].hasID(p.focus) {
				end++
			}
			if i < p.offset {
				p.offset = i
			} else if end >= p.offset+m.bodyHeight() {
				p.offset = end - m.bodyHeight() + 1
			}
			break
		}
	}
}

func (m *model) moveFocus(delta int) {
	ids := []string{"tabs"}
	for _, r := range m.rows() {
		if r.id != "" {
			ids = append(ids, r.id)
		}
	}
	p := &m.panels[m.tab]
	at := slices.Index(ids, p.focus)
	if at < 0 && delta < 0 {
		at = 0
	}
	p.focus = ids[(at+delta+len(ids))%len(ids)]
	m.focusInputs()
	m.focusVisible()
}

func (m *model) switchTab(tab int) {
	m.tab, m.tabHeading = (tab+3)%3, (tab+3)%3
	m.focusInputs()
	if m.tab == 1 && m.follow {
		m.scroll(1 << 20)
	}
}

func newInput(value string) textinput.Model {
	input := textinput.New()
	input.Prompt = ""
	input.SetVirtualCursor(false)
	input.SetStyles(textinput.Styles{Cursor: textinput.CursorStyle{Shape: tea.CursorBlock, Blink: true}})
	input.SetValue(value)
	input.CursorEnd()
	return input
}

func (m *model) openInput(action, title, value string) tea.Cmd {
	m.dialog = &dialog{kind: "input", action: action, title: title, input: newInput(value), editing: true}
	return m.dialog.input.Focus()
}

func (m *model) choices(action, title string, options []option) {
	m.dialog = &dialog{kind: "choice", action: action, title: title, options: options}
}

func (m *model) confirm(action, title string) {
	m.dialog = &dialog{kind: "confirm", action: action, title: title,
		options: []option{{"Cancel / keep current state", ""}, {"Confirm", ""}}}
}

func targetError(target string) string {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "HTTPS URL must be absolute with a host and no credentials."
	}
	return ""
}

func (m *model) validate(execute bool) string {
	c := m.config
	if err := targetError(c.target); err != "" {
		m.panels[0].focus = "target"
		return err
	}
	for i, o := range c.offers {
		if o.mode == "Explicit" && len(o.values) == 0 {
			m.panels[0].focus = fmt.Sprintf("edit:%d", i)
			return o.name + ": choose explicit values (no default fallback)."
		}
		if execute && o.mode == "Explicit" && (c.backend == "OpenSSL" || i >= 2) {
			m.panels[0].focus = fmt.Sprintf("mode:%d", i)
			return o.name + ": explicit execution is unavailable in this illustrative fixture; values are retained."
		}
	}
	if (c.trust == "Custom only" || c.trust == "System + custom") && c.ca == "" {
		m.panels[0].focus = "ca"
		return "Custom trust requires CA material; choose Replace CA."
	}
	return ""
}

func (m *model) error(message string) {
	m.notice = "ERROR: " + message
	m.focusInputs()
	m.focusVisible()
}

func (m *model) start() tea.Cmd {
	if m.running() {
		return nil
	}
	if err := m.validate(true); err != "" {
		m.error(err)
		return nil
	}
	m.snapshot, m.result = clone(m.config), nil
	m.run++
	m.state, m.started, m.elapsed, m.completed = "Running", time.Now(), 0, 0
	m.logs, m.discarded, m.unread, m.follow = nil, 0, 0, true
	m.log("START: immutable configuration captured; all activity is simulated.")
	m.switchTab(1)
	m.notice = "Running. Config is read-only. Ctrl+X cancels; F8 delivers a simulated result."
	id := m.run
	return tea.Tick(time.Second, func(time.Time) tea.Msg { return tick{id} })
}

func (m *model) cancel() tea.Cmd {
	if m.state != "Running" {
		return nil
	}
	m.state = "Cancelling"
	m.log("CANCEL REQUESTED: awaiting the matching terminal result.")
	outcome := "Cancelled"
	if m.scenario == "Cancellation/completion race" {
		outcome = "Completed"
	}
	id := m.run
	return tea.Tick(900*time.Millisecond, func(time.Time) tea.Msg { return finish{id, outcome} })
}

func (m *model) fixture(outcome string) *report {
	s := m.snapshot
	if s.target == "" {
		s = clone(m.config)
	}
	r := &report{outcome: outcome, operation: s.operation, backend: s.backend, target: s.target}
	r.sections = []section{
		{title: "Inputs and outcome", body: fmt.Sprintf("**SIMULATED %s**\n\n- Operation: %s\n- Backend: %s\n- Requested offer: captured configuration snapshot.\n- Unavailable values are not inferred from requested settings.", outcome, s.operation, s.backend)},
		{title: "TLS observations", body: "- Version: TLS 1.3 (fixture)\n- Cipher suite: TLS_AES_128_GCM_SHA256 (fixture)\n- Group: unavailable; backend did not report it.\n- Signature: unavailable; backend did not report it."},
		{title: "Certificate / verification", body: "- Verification outcome: fixture only.\n- Trust policy is distinct from negotiated connection details.\n- No certificate or private-key material is loaded by this prototype."},
		{title: "HTTP / failure stage", body: "- HTTP response: 200 (fixture; not a network request).\n- Body contents are omitted.\n- Header values and query values are masked by default during export."},
	}
	for _, o := range s.offers {
		values := "backend-selected"
		if o.mode == "Explicit" {
			values = strings.Join(o.values, ", ")
		}
		r.sections[0].body += fmt.Sprintf("\n- %s: %s (%s)", o.name, o.mode, values)
	}
	if outcome != "Completed" {
		r.sections[3].body = "- HTTP response: unavailable.\n- Failure stage: " + outcome + " (simulated).\n- Partial TLS observations above are illustrative returned data, not inferred capability."
	}
	if s.operation == "Server capability discovery" {
		r.sections[3].body = fmt.Sprintf("- Completed attempts: %d / planned 8.\n- Unattempted combinations remain untested, not unsupported.\n- Discovery is handshake-only; no HTTP body or GET result.", m.completed)
		if m.completed == 0 {
			r.sections[1].body = "- No TLS observations returned before the run ended."
			r.sections[2].body = "- Certificate/verification observations unavailable."
		}
	}
	count := 0
	if s.operation == "Server capability discovery" {
		count = m.completed
	} else if m.scenario == "Long report / export" || m.scenario == "Export failure" {
		count = 8
	}
	for i := 1; i <= count; i++ {
		r.sections = append(r.sections, section{title: fmt.Sprintf("Observation %d - detail fixture", i),
			body:      fmt.Sprintf("- Requested: illustrative offer %d.\n- Observed: fixture values; unavailable fields remain unavailable.\n- Outcome: representative observation, not a real server capability.\n\nSearch example: observation detail %d.\n\nThe report exports every section even when it is collapsed.", i, i),
			collapsed: i > 2})
	}
	return r
}

func (m *model) exportMarkdown(query, headers bool) string {
	r := m.result
	target := r.target
	if !query {
		if u, err := url.Parse(target); err == nil && u.RawQuery != "" {
			u.RawQuery = "REDACTED"
			target = u.String()
		}
	}
	value := "[REDACTED]"
	if headers {
		value = "fixture-header-value"
	}
	text := fmt.Sprintf("# SIMULATED test report\n\nOutcome: %s\n\nTarget: %s\n\nResponse header: %s\n", r.outcome, target, value)
	for _, s := range r.sections {
		text += "\n## " + s.title + "\n\n" + s.body + "\n"
	}
	return text
}

func (m *model) save(overwrite bool) {
	if err := m.validate(false); err != "" {
		m.error(err)
		return
	}
	if strings.Contains(m.config.path, "denied") {
		m.error("Simulated permission failure. In-memory file and form unchanged.")
		return
	}
	if _, exists := m.files[m.config.path]; exists && !overwrite {
		m.confirm("save", "Overwrite simulated configuration "+m.config.path+"?")
		return
	}
	m.files[m.config.path] = clone(m.config)
	m.saved, m.dirty = clone(m.config), false
	m.notice = "SAVED IN MEMORY: " + m.config.path + " (no real file was written)."
}

func (m *model) load(discard bool) {
	c, ok := m.files[m.config.path]
	if !ok {
		m.error("Simulated missing/invalid configuration. Current draft preserved. Try /demo/config.json.")
		return
	}
	if m.dirty && !discard {
		m.confirm("load", "Discard unsaved edits and load validated in-memory configuration?")
		return
	}
	path := m.config.path
	m.config, m.saved = clone(c), clone(c)
	m.config.path, m.saved.path, m.dirty = path, path, false
	m.syncInputs()
	m.notice = "LOADED IN MEMORY: " + path + ". No networking started."
}

func (m *model) activate(id string) tea.Cmd {
	if id == "tabs" {
		m.switchTab(m.tabHeading)
		return nil
	}
	if m.tab == 0 && m.running() {
		m.notice = "READ-ONLY: configuration/actions are locked until the active run returns."
		return nil
	}
	switch id {
	case "operation":
		m.choices(id, "Choose operation", []option{{"HTTPS test", "One HTTPS GET and its connection/HTTP outcome."}, {"Server capability discovery", "Handshake-only bounded attempts; not an HTTP GET."}})
	case "backend":
		m.choices(id, "Choose backend", []option{{"Go", "Current native backend; explicit-offer limitations remain."}, {"OpenSSL", "Alternative backend; this fixture retains unsupported explicit choices."}})
	case "trust":
		m.choices(id, "Choose trust policy", []option{{"System", "Use system roots."}, {"System + custom", "Use system roots and supplied CA material."}, {"Custom only", "Use only supplied CA material."}, {"Unverified", "Do not verify peer trust; does not change offer support."}})
	case "target":
		m.focusInputs()
		return nil
	case "path":
		m.focusInputs()
		return nil
	case "ca":
		return m.openInput(id, "Replace CA (simulated; use /demo/ca.pem or a failing path)", "/demo/ca.pem")
	case "legacy":
		m.config.legacy, m.dirty = !m.config.legacy, true
	case "insecure":
		m.config.insecure, m.dirty = !m.config.insecure, true
	case "hybrid":
		m.config.hybrid, m.dirty = !m.config.hybrid, true
	case "save":
		m.save(false)
	case "load":
		m.load(false)
	case "start":
		return m.start()
	case "cancel":
		return m.cancel()
	case "complete":
		id, outcome := m.run, m.nextOutcome()
		return func() tea.Msg { return finish{id, outcome} }
	case "follow":
		m.follow, m.unread = true, 0
		m.scroll(1 << 20)
	case "search":
		return m.openInput("search", "Search full logical report (literal, case-insensitive)", m.search)
	case "clear":
		m.search, m.match = "", 0
	case "next":
		m.jumpMatch(1)
	case "previous":
		m.jumpMatch(-1)
	case "export":
		if m.result != nil {
			m.dialog = &dialog{kind: "export", title: "Export Markdown - simulated, in-memory only",
				input: newInput("/demo/report.md")}
		}
	default:
		var i int
		if _, err := fmt.Sscanf(id, "mode:%d", &i); err == nil && i < len(m.config.offers) {
			o := &m.config.offers[i]
			if o.mode == "Default" {
				o.mode = "Explicit"
				if i == 0 && len(o.values) == 0 && m.config.backend == "Go" {
					o.values, o.snapshot = []string{"TLS 1.2", "TLS 1.3"}, true
				}
			} else {
				o.mode = "Default"
			}
			m.dirty = true
			m.notice = "Mode updated in draft. Edit selections is a separate Apply/Cancel transaction."
		} else if _, err := fmt.Sscanf(id, "edit:%d", &i); err == nil && i < len(m.config.offers) {
			m.dialog = &dialog{kind: "multi", title: m.config.offers[i].name + " - illustrative catalog",
				offerIndex: i, options: catalogs[i], chosen: slices.Clone(m.config.offers[i].values), input: newInput(""), control: "list"}
		} else if _, err := fmt.Sscanf(id, "section:%d", &i); err == nil && m.result != nil && i < len(m.result.sections) {
			m.result.sections[i].collapsed = !m.result.sections[i].collapsed
		}
	}
	return nil
}

func (m *model) nextOutcome() string {
	if m.scenario == "HTTPS failure" {
		return "Failed"
	}
	return "Completed"
}

func (m *model) jumpMatch(delta int) {
	rows := m.rows()
	if m.matchCount == 0 {
		m.notice = "No matches. Search full report content first."
		return
	}
	m.match = (m.match + delta + m.matchCount) % m.matchCount
	target := m.matchRows[m.match]
	m.panels[2].offset = len(m.layout(rows[:target]))
	m.notice = fmt.Sprintf("Match %d/%d; search view is plain text, export is unchanged.", m.match+1, m.matchCount)
}

func (m *model) scenarios() {
	m.choices("scenario", "GUIDED SCENARIOS - presets reset simulated run state; no real I/O", []option{
		{"HTTPS success", "Start; inspect locked Config; F8 finishes without stealing focus."},
		{"Discovery partial cancellation", "Counts advance; Ctrl+X returns partial fixture observations."},
		{"HTTPS failure", "F8 delivers failure with partial fixture details."},
		{"Cancellation/completion race", "Ctrl+X requests cancellation; completion wins the simulated race."},
		{"Stale result rejection", "Inject an old-run result; current run must remain Running."},
		{"Long report / export", "Search collapsed/off-screen observations; export all sections."},
		{"Invalid draft / load failure", "Invalid URL; failed Start/Save; invalid in-memory Load preserves edits."},
		{"Embedded CA / replacement failure", "Loaded CA is usable without a source path; failed replacement preserves it."},
		{"Export failure", "Destination includes denied; no real file is touched."},
		{"Log overflow", "1005 simulated events; bounded rolling log and discard notice."},
		{"Toggle 80x25 frame", "Constrain frame to minimum size; actual terminal may be smaller."},
		{"Toggle no-color", "Review text/marker focus and status without colors."},
		{"Restore actual terminal size", "Remove the 80x25 frame constraint."},
	})
}

func (m *model) inspect() {
	var text strings.Builder
	fmt.Fprintf(&text, "Active tab: %d | Focus: %s\nRun: %d | State: %s | Scenario: %s\nElapsed: %ds | Completed attempts: %d\nDirty draft: %v | Quit pending: %v\nLog entries: %d | discarded: %d | unread: %d | follow: %v\nSearch: %q | Match: %d/%d\n",
		m.tab+1, m.panels[m.tab].focus, m.run, m.state, m.scenario, m.elapsed, m.completed,
		m.dirty, m.quitting, len(m.logs), m.discarded, m.unread, m.follow, m.search, m.match+1, m.matchCount)
	fmt.Fprintf(&text, "Last feedback: %s\n", m.notice)
	fmt.Fprintf(&text, "Last key received: %s\n", m.lastKey)
	for _, entry := range []struct {
		name string
		c    configuration
	}{{"EDITABLE CONFIGURATION", m.config}, {"IMMUTABLE RUN SNAPSHOT", m.snapshot}} {
		c := entry.c
		fmt.Fprintf(&text, "\n%s\nOperation: %s | Backend: %s\nTarget: %s\nTrust: %s | CA: %s\nLegacy: %v | Insecure: %v | Disable hybrid: %v\nPath: %s\n",
			entry.name, c.operation, c.backend, c.target, c.trust, c.ca, c.legacy, c.insecure, c.hybrid, c.path)
		for _, o := range c.offers {
			fmt.Fprintf(&text, "%s: mode=%s snapshot=%v values=%s\n", o.name, o.mode, o.snapshot, strings.Join(o.values, ", "))
		}
	}
	for _, path := range slices.Sorted(maps.Keys(m.files)) {
		fmt.Fprintf(&text, "\nIN-MEMORY CONFIGURATION: %s\n", path)
	}
	for _, path := range slices.Sorted(maps.Keys(m.exports)) {
		fmt.Fprintf(&text, "\nIN-MEMORY EXPORT: %s\n%s\n", path, m.exports[path])
	}
	m.dialog = &dialog{kind: "inspect", title: "FULL SIMULATED STATE / EXPORT PREVIEW", message: text.String()}
}

func (m *model) preset(name string) tea.Cmd {
	switch name {
	case "Toggle 80x25 frame":
		if m.forcedWidth == 0 {
			m.forcedWidth, m.forcedHeight = 80, 25
		} else {
			m.forcedWidth, m.forcedHeight = 0, 0
		}
		m.focusVisible()
		return nil
	case "Restore actual terminal size":
		m.forcedWidth, m.forcedHeight = 0, 0
		return nil
	case "Toggle no-color":
		m.noColor = !m.noColor
		return nil
	}
	m.run++
	m.state, m.result, m.scenario = "Idle", nil, name
	m.config, m.logs, m.discarded, m.unread, m.dirty = defaults(), nil, 0, 0, false
	m.search, m.match, m.follow, m.quitting = "", 0, true, false
	m.panels = [3]panel{{focus: "target"}, {focus: "cancel"}, {focus: "search"}}
	m.tab = 0
	defer m.syncInputs()
	switch name {
	case "Discovery partial cancellation":
		m.config.operation = "Server capability discovery"
	case "Invalid draft / load failure":
		m.config.target, m.config.path, m.dirty = "not-an-https-url", "/demo/invalid.json", true
		m.notice = "Try Start, Save, and Load. The invalid draft must survive failures."
		return nil
	case "Embedded CA / replacement failure":
		m.config.trust, m.config.ca = "Custom only", "Embedded PEM from simulated configuration"
		m.files["/demo/embedded.json"] = clone(m.config)
		m.panels[0].focus = "ca"
		m.focusVisible()
		return m.openInput("ca", "Replace CA: this failing path must preserve embedded material", "/denied/missing.pem")
	case "Long report / export", "Export failure":
		m.snapshot = clone(m.config)
		m.snapshot.target = "https://example.test/?demo=private-fixture"
		m.state, m.result = "Completed", m.fixture("Completed")
		m.switchTab(2)
		if name == "Export failure" {
			m.activate("export")
			m.dialog.input.SetValue("/denied/report.md")
		}
		return nil
	case "Log overflow":
		m.snapshot, m.state = clone(m.config), "Completed"
		for i := 0; i < 1005; i++ {
			m.log(fmt.Sprintf("SIMULATED diagnostic event %d", i+1))
		}
		m.switchTab(1)
		return nil
	}
	cmd := m.start()
	if name == "Stale result rejection" {
		old := m.run - 1
		return tea.Batch(cmd, func() tea.Msg { return finish{old, "Failed"} })
	}
	return cmd
}

func (m *model) filtered() []option {
	d := m.dialog
	if d == nil {
		return nil
	}
	if d.kind != "multi" {
		return d.options
	}
	var result []option
	for _, o := range d.options {
		if strings.Contains(strings.ToLower(o.name+" "+o.description), strings.ToLower(d.input.Value())) {
			result = append(result, o)
		}
	}
	return result
}

func (m *model) applyInput() {
	d := m.dialog
	value := d.input.Value()
	switch d.action {
	case "target":
		m.config.target, m.dirty = value, true
	case "path":
		m.config.path = value
	case "ca":
		if value != "/demo/ca.pem" {
			m.dialog = nil
			m.error("Simulated CA replacement failed. Previous CA material is retained.")
			return
		}
		m.config.ca, m.dirty = "File: /demo/ca.pem (simulated embedded bytes)", true
	case "search":
		m.search, m.match = value, 0
	}
	m.dialog = nil
	if d.action == "target" {
		if err := m.validate(false); err != "" {
			m.error(err)
		}
	}
	if d.action == "search" {
		m.jumpMatch(0)
	}
}

func (m *model) exportApply(overwrite bool) {
	d := m.dialog
	path := d.input.Value()
	if strings.Contains(path, "denied") || strings.TrimSpace(path) == "" {
		d.message = "ERROR: simulated destination/write failure. Report and existing file retained."
		return
	}
	if _, ok := m.exports[path]; ok && !overwrite {
		d.kind, d.index = "overwrite", 0
		return
	}
	text := m.exportMarkdown(d.query, d.headers)
	m.exports[path] = text
	m.notice = fmt.Sprintf("EXPORTED IN MEMORY: %s (%d bytes, complete report). F5 resets demo; no real file written.", path, len(text))
	m.dialog = nil
}

func (m *model) multiControl(control string) tea.Cmd {
	d := m.dialog
	d.control, d.editing = control, control == "filter"
	if d.editing {
		return d.input.Focus()
	}
	d.input.Blur()
	return nil
}

func (m *model) dialogKey(key string, msg tea.KeyPressMsg) tea.Cmd {
	d := m.dialog
	if (d.kind == "help" || d.kind == "inspect") && (key == "pgup" || key == "pgdown" || key == "up" || key == "down") {
		delta := 1
		if key == "pgup" || key == "up" {
			delta = -1
		}
		if key == "pgup" || key == "pgdown" {
			delta *= m.bodyHeight() - 1
		}
		d.scroll = max(0, d.scroll+delta)
		return nil
	}
	if d.kind == "multi" && (key == "tab" || key == "shift+tab") {
		order := []string{"filter", "list", "apply", "cancel"}
		delta := 1
		if key == "shift+tab" {
			delta = -1
		}
		at := slices.Index(order, d.control)
		return m.multiControl(order[(max(0, at)+delta+len(order))%len(order)])
	}
	if d.kind == "multi" && (d.control == "apply" || d.control == "cancel") {
		switch key {
		case "enter", "space":
			if d.control == "cancel" {
				m.dialog = nil
				m.notice = "Selection editor cancelled; opening choices retained."
				return nil
			}
			key = "enter"
		case "left", "right":
			if d.control == "apply" {
				return m.multiControl("cancel")
			}
			return m.multiControl("apply")
		case "up":
			return m.multiControl("list")
		case "down":
			return nil
		}
	}
	if key == "esc" || key == "ctrl+g" {
		if d.editing && d.kind != "input" {
			d.editing = false
			d.input.Blur()
			if d.kind == "multi" {
				d.control = "list"
			}
			return nil
		}
		m.dialog = nil
		m.notice = "Dialog cancelled; opening selections/material/report retained."
		return nil
	}
	if d.kind == "input" {
		if key == "enter" {
			m.applyInput()
			return nil
		}
		var cmd tea.Cmd
		d.input, cmd = d.input.Update(msg)
		return cmd
	}
	if d.editing {
		if key == "enter" || key == "tab" {
			d.editing = false
			d.input.Blur()
			d.index = 0
			if d.kind == "multi" {
				d.control = "list"
			}
			return nil
		}
		var cmd tea.Cmd
		d.input, cmd = d.input.Update(msg)
		d.index = 0
		return cmd
	}
	options := m.filtered()
	switch key {
	case "/":
		if d.kind == "multi" || d.kind == "export" {
			d.editing = true
			if d.kind == "multi" {
				d.control = "filter"
			}
			return d.input.Focus()
		}
	case "up", "shift+tab":
		d.index = max(0, d.index-1)
	case "down", "tab":
		count := len(options)
		if d.kind == "export" {
			count = 5
		} else if d.kind == "overwrite" {
			count = 2
		}
		d.index = min(max(0, count-1), d.index+1)
	case "space":
		if d.kind == "multi" && len(options) > 0 {
			name := options[d.index].name
			if i := slices.Index(d.chosen, name); i >= 0 {
				d.chosen = slices.Delete(d.chosen, i, i+1)
			} else {
				d.chosen = append(d.chosen, name)
			}
		} else if d.kind == "export" && d.index == 1 {
			d.query = !d.query
		} else if d.kind == "export" && d.index == 2 {
			d.headers = !d.headers
		} else if d.kind != "multi" {
			return m.dialogKey("enter", msg)
		}
	case "enter":
		switch d.kind {
		case "help", "inspect":
			m.dialog = nil
		case "multi":
			m.config.offers[d.offerIndex].values = slices.Clone(d.chosen)
			m.config.offers[d.offerIndex].snapshot = false
			m.dirty, m.dialog = true, nil
			m.notice = "Selections applied. Mode is unchanged; explicit empty sets remain incomplete."
		case "export":
			switch d.index {
			case 0:
				d.editing = true
				return d.input.Focus()
			case 1:
				d.query = !d.query
			case 2:
				d.headers = !d.headers
			case 3:
				m.exportApply(false)
			default:
				m.dialog = nil
			}
		case "overwrite":
			if d.index == 1 {
				m.exportApply(true)
			} else {
				m.dialog = nil
				m.notice = "Export overwrite declined; existing in-memory file unchanged."
			}
		case "confirm":
			m.dialog = nil
			if d.index == 1 {
				switch d.action {
				case "save":
					m.save(true)
				case "load":
					m.load(true)
				case "quit":
					m.quitting = true
					return m.cancel()
				}
			}
		case "choice":
			if len(options) == 0 {
				break
			}
			name := options[d.index].name
			m.dialog = nil
			switch d.action {
			case "operation":
				m.config.operation, m.dirty = name, true
			case "backend":
				m.config.backend, m.dirty = name, true
			case "trust":
				m.config.trust, m.dirty = name, true
			case "scenario":
				return m.preset(name)
			}
		}
	}
	return nil
}

func (m *model) scroll(delta int) {
	p := &m.panels[m.tab]
	count := len(m.layout(m.rows()))
	p.offset = max(0, min(p.offset+delta, max(0, count-m.bodyHeight())))
	if m.tab == 1 {
		m.follow = p.offset >= max(0, count-m.bodyHeight())
		if m.follow {
			m.unread = 0
		}
	}
}

func (m *model) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := message.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		w, h := m.size()
		if w >= 80 && h >= 25 {
			m.focusVisible()
		}
	case tick:
		if msg.run != m.run || !m.running() {
			return m, nil
		}
		m.elapsed = int(time.Since(m.started).Seconds())
		if m.snapshot.operation == "Server capability discovery" && m.state == "Running" {
			m.completed = min(8, m.completed+1)
			m.log(fmt.Sprintf("PROGRESS: %d completed / 8 planned (simulated).", m.completed))
			if m.completed == 8 {
				return m, func() tea.Msg { return finish{msg.run, "Completed"} }
			}
		}
		if m.follow && m.tab == 1 {
			m.scroll(1 << 20)
		}
		return m, tea.Tick(time.Second, func(time.Time) tea.Msg { return tick{msg.run} })
	case finish:
		if msg.run != m.run || !m.running() {
			m.notice = "STALE RESULT REJECTED: current run/report unchanged."
			return m, nil
		}
		m.state, m.elapsed = msg.outcome, int(time.Since(m.started).Seconds())
		m.focusInputs()
		m.result = m.fixture(msg.outcome)
		m.search, m.match = "", 0
		m.log("END: " + msg.outcome + ". Actual fixture report is now available.")
		m.notice = msg.outcome + ": Report available. Your active tab has not changed."
		if m.follow && m.tab == 1 {
			m.scroll(1 << 20)
		}
		if m.quitting {
			return m, tea.Quit
		}
	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	case tea.KeyPressMsg:
		key := msg.String()
		m.lastKey = key
		if key == "ctrl+c" {
			if !m.running() {
				return m, tea.Quit
			}
			m.confirm("quit", "Cancel the active run, await cleanup, and quit?")
			return m, nil
		}
		if key == "ctrl+x" && m.running() {
			return m, m.cancel()
		}
		if m.dialog != nil {
			return m, m.dialogKey(key, msg)
		}
		if m.tab == 0 && !m.running() && (m.panels[0].focus == "target" || m.panels[0].focus == "path") {
			id := m.panels[0].focus
			switch key {
			case "tab", "shift+tab", "f1", "f2", "f3", "f4", "f5", "f8", "f9", "ctrl+tab", "ctrl+shift+tab", "shift+ctrl+tab":
			case "enter":
				if err := targetError(m.config.target); id == "target" && err != "" {
					m.error(err)
				} else {
					m.moveFocus(1)
				}
				return m, nil
			default:
				input := m.inputs[id]
				var cmd tea.Cmd
				input, cmd = input.Update(msg)
				m.inputs[id] = input
				if id == "target" {
					m.dirty = m.dirty || m.config.target != input.Value()
					m.config.target = input.Value()
				} else {
					m.config.path = input.Value()
				}
				return m, cmd
			}
		}
		switch key {
		case "f1":
			m.dialog = &dialog{kind: "help", title: "CONTEXT HELP - prototype, not production"}
		case "f5":
			m.scenarios()
		case "f9":
			m.inspect()
		case "f8":
			if m.running() {
				id, outcome := m.run, m.nextOutcome()
				return m, func() tea.Msg { return finish{id, outcome} }
			}
		case "f2":
			m.switchTab(0)
		case "f3":
			m.switchTab(1)
		case "f4":
			m.switchTab(2)
		case "ctrl+tab":
			m.switchTab(m.tab + 1)
		case "ctrl+shift+tab", "shift+ctrl+tab":
			m.switchTab(m.tab - 1)
		case "tab":
			if m.panels[0].focus == "target" && m.tab == 0 && !m.running() {
				if err := targetError(m.config.target); err != "" {
					m.notice = "ERROR: " + err
				}
			}
			m.moveFocus(1)
		case "shift+tab":
			m.moveFocus(-1)
		case "left":
			if m.panels[m.tab].focus == "tabs" {
				m.tabHeading = (m.tabHeading + 2) % 3
			}
		case "right":
			if m.panels[m.tab].focus == "tabs" {
				m.tabHeading = (m.tabHeading + 1) % 3
			}
		case "up":
			m.scroll(-1)
		case "down":
			m.scroll(1)
		case "pgup":
			m.scroll(-(m.bodyHeight() - 1))
		case "pgdown":
			m.scroll(m.bodyHeight() - 1)
		case "/", "n", "N":
			if m.tab == 2 {
				if key == "/" {
					return m, m.activate("search")
				} else if key == "n" {
					m.jumpMatch(1)
				} else {
					m.jumpMatch(-1)
				}
			}
		case "enter", "space":
			return m, m.activate(m.panels[m.tab].focus)
		}
	case tea.MouseClickMsg:
		if msg.Button != tea.MouseLeft {
			break
		}
		if m.dialog != nil {
			return m, m.dialogClick(msg.X, msg.Y)
		}
		w, h := m.size()
		if msg.X >= w || msg.Y >= h {
			break
		}
		if msg.Y >= 1 && msg.Y <= 3 && msg.X < 72 {
			tab := min(2, msg.X/24)
			m.switchTab(tab)
		} else if msg.X >= 2 && msg.X < w-2 && msg.Y >= 6 && msg.Y < h-3 {
			lines := m.layout(m.rows())
			at := msg.Y - 6 + m.panels[m.tab].offset
			if at < len(lines) && lines[at].idAt(msg.X-2) != "" {
				id := lines[at].idAt(msg.X - 2)
				m.panels[m.tab].focus = id
				m.focusInputs()
				return m, m.activate(id)
			}
		}
	case tea.MouseWheelMsg:
		if m.dialog != nil {
			d := m.dialog
			delta := 1
			if msg.Button == tea.MouseWheelUp {
				delta = -1
			}
			if d.kind == "inspect" || d.kind == "help" {
				d.scroll = max(0, d.scroll+3*delta)
			} else {
				d.index = max(0, min(len(m.filtered())-1, d.index+delta))
			}
		} else {
			_, h := m.size()
			w, _ := m.size()
			if msg.X >= 2 && msg.X < w-2 && msg.Y >= 6 && msg.Y < h-3 {
				if msg.Button == tea.MouseWheelUp {
					m.scroll(-3)
				} else {
					m.scroll(3)
				}
			}
		}
	}
	return m, nil
}

func (m *model) dialogLines() []line {
	d := m.dialog
	w, _ := m.size()
	r := []row{heading(d.title), info("SIMULATION ONLY - no network or disk writes")}
	switch d.kind {
	case "input":
		d.input.SetWidth(max(10, w-8))
		r = append(r, row{id: "dialogInput", text: d.input.View()}, info("Enter: apply | Esc: cancel"))
	case "inspect":
		r = append(r, info(d.message), info("Esc/Enter: return | PgUp/PgDn or wheel: scroll state"))
	case "help":
		r = append(r, info("F2 Config | F3 Execution | F4 Report | F5 scenarios"),
			info("Tab/Shift+Tab: controls, including tab strip. Arrows + Enter activate tab."),
			info("Ctrl+Tab variants work only when distinct terminal events reach the app."),
			info("Enter/Space: action | PgUp/PgDn: body | wheel: hovered pane"),
			info("Ctrl+X: cancel active run | Ctrl+C: quit (active run asks first)"),
			info("F8: SIMULATE completion | /: report search | n/N: next/previous"),
			info("F9: inspect complete model state and simulated exported Markdown"),
			info("Dialogs capture tab shortcuts. Esc cancels and restores prior focus."),
			info("Colors use ANSI palette; NO_COLOR or --no-color removes them."),
			info("Review gap: native tmux forwarding and perceived usability require your terminal."),
			info("Fixture catalogs/validation are illustrative, not the backend capability matrix."),
			info("Enter/Esc: return"))
	case "export", "overwrite":
		if d.kind == "overwrite" {
			r = append(r, info("Existing simulated report file. Overwrite?"))
			for i, label := range []string{"Cancel - keep existing file", "Confirm overwrite"} {
				r = append(r, row{id: fmt.Sprintf("dialog:%d", i), text: label, kind: "button"})
			}
		} else {
			d.input.SetWidth(max(10, w-26))
			path := d.input.Value()
			if d.editing {
				path = d.input.View()
			}
			for i, label := range []string{"Destination: " + path, mark(d.query) + " Include full URL query", mark(d.headers) + " Include full response-header values", "Export complete report", "Cancel export"} {
				prefix := "  "
				if d.index == i {
					prefix = "> "
				}
				if i >= 3 {
					r = append(r, row{id: fmt.Sprintf("dialog:%d", i), text: label, kind: "button"})
				} else {
					r = append(r, row{id: fmt.Sprintf("dialog:%d", i), text: prefix + label})
				}
			}
			r = append(r, info("Tab/Up/Down: options | Enter/Space: activate | /: edit destination"),
				info("New export defaults are private. HTTP bodies are always omitted."))
		}
		r = append(r, info(d.message))
	case "multi":
		r = r[:1]
		d.input.SetWidth(max(10, w-52))
		filter := d.input.Value()
		if d.editing {
			filter = d.input.View()
		}
		r = append(r, action("filter", fmt.Sprintf("Filter [/]: %s | %d selected (including hidden)", filter, len(d.chosen))),
			info("Arrows move  Space toggle  Tab focus buttons  Enter apply"))
		fallthrough
	default:
		options := m.filtered()
		if d.kind == "confirm" {
			options = d.options
		}
		if len(options) == 0 {
			r = append(r, info("No matching options. Hidden selections are retained."))
		}
		for i, o := range options {
			prefix := "  "
			if d.index == i && (d.kind != "multi" || d.control == "list") {
				prefix = "> "
			}
			if d.kind == "multi" {
				prefix += mark(slices.Contains(d.chosen, o.name)) + " "
			}
			if d.kind == "confirm" {
				r = append(r, row{id: fmt.Sprintf("dialog:%d", i), text: o.name, kind: "button"})
			} else {
				r = append(r, row{id: fmt.Sprintf("dialog:%d", i), text: prefix + o.name})
			}
			if o.description != "" {
				r = append(r, info("    "+o.description))
			}
		}
		if d.kind == "multi" {
			r = append(r, action("apply", "Apply selections"), action("cancelDialog", "Cancel"))
		}
	}
	lines := m.layout(r)
	focusID := fmt.Sprintf("dialog:%d", d.index)
	if d.kind == "multi" {
		switch d.control {
		case "filter":
			focusID = "filter"
		case "apply":
			focusID = "apply"
		case "cancel":
			focusID = "cancelDialog"
		}
	}
	for i, l := range lines {
		if l.hasID(focusID) {
			end := i
			for end+1 < len(lines) && lines[end+1].hasID(focusID) {
				end++
			}
			d.scroll = max(min(d.scroll, i), end-m.bodyHeight()+1)
			break
		}
	}
	return lines
}

func (m *model) dialogClick(x, y int) tea.Cmd {
	_, h := m.size()
	w, _ := m.size()
	if x < 2 || x >= w-2 || y < 6 || y >= h-3 {
		return nil
	}
	lines := m.dialogLines()
	at := y - 6 + m.dialog.scroll
	if at >= len(lines) {
		return nil
	}
	id := lines[at].idAt(x - 2)
	if id == "filter" {
		return m.multiControl("filter")
	} else if id == "cancelDialog" {
		m.dialog = nil
		m.notice = "Selection editor cancelled; opening choices retained."
	} else if id == "apply" {
		m.multiControl("apply")
		return m.dialogKey("enter", tea.KeyPressMsg{})
	} else {
		var index int
		if _, err := fmt.Sscanf(id, "dialog:%d", &index); err == nil {
			m.dialog.index = index
			m.dialog.editing = false
			m.dialog.input.Blur()
			key := "enter"
			if m.dialog.kind == "multi" {
				m.dialog.control = "list"
				key = "space"
			}
			return m.dialogKey(key, tea.KeyPressMsg{})
		}
	}
	return nil
}

func (m *model) View() tea.View {
	w, h := m.size()
	if w < 80 || h < 25 {
		content := fmt.Sprintf("PROTOTYPE - resize to 80x25 (now %dx%d)\nState: %s; data/run preserved.\nCtrl+X cancel | Ctrl+C quit", w, h, m.state)
		v := tea.NewView(ansi.Wrap(content, w, ""))
		v.AltScreen, v.MouseMode = true, tea.MouseModeCellMotion
		return v
	}
	title := m.style(" TLS TEST", "accent") + m.style("   Interaction prototype", "muted")
	badge := m.style(" SIMULATED ", "warning")
	title += strings.Repeat(" ", max(1, w-ansi.StringWidth(title)-ansi.StringWidth(badge))) + badge
	var tabs []string
	tabFocus := m.dialog == nil && m.panels[m.tab].focus == "tabs"
	for i, name := range []string{"F2 Config", "F3 Execution", "F4 Report"} {
		label := "  " + name
		if i == m.tab {
			label = "* " + name
		}
		if tabFocus && i == m.tabHeading {
			label = "> " + name
		}
		if i == 2 && m.result != nil {
			label += " [ready]"
		}
		tabStyle := m.boxStyle(i == m.tab).Width(23)
		if tabFocus && i == m.tabHeading {
			tabStyle = tabStyle.Border(lipgloss.ThickBorder()).Bold(true)
			if !m.noColor {
				tabStyle = tabStyle.BorderForeground(lipgloss.Color("#f8fafc")).
					Foreground(lipgloss.Color("#f8fafc"))
			}
		}
		tabs = append(tabs, tabStyle.Render(label))
	}
	draft := "Saved draft"
	if m.dirty {
		draft = "Unsaved changes"
	}
	stateKind := "muted"
	if m.running() {
		stateKind = "warning"
		draft = "Configuration read-only"
	} else if m.state == "Completed" {
		stateKind = "good"
	} else if m.state == "Failed" {
		stateKind = "error"
	}
	status := " " + m.style("[ "+m.state+" ]", stateKind) + "   " + m.style(draft, "muted")
	if tabFocus {
		status = m.style(" TABS FOCUSED: Left/Right choose, Enter opens", "accent")
	}
	lines := m.layout(m.rows())
	offset := &m.panels[m.tab].offset
	if m.dialog != nil {
		lines = m.dialogLines()
		offset = &m.dialog.scroll
	}
	bodyHeight := m.bodyHeight()
	*offset = max(0, min(*offset, max(0, len(lines)-bodyHeight)))
	position := fmt.Sprintf("%d-%d / %d", *offset+1, min(*offset+bodyHeight, len(lines)), len(lines))
	status += strings.Repeat(" ", max(1, w-ansi.StringWidth(status)-len(position)-1)) + m.style(position, "muted")
	var content strings.Builder
	content.WriteString(ansi.Truncate(title, w, "") + "\n")
	content.WriteString(lipgloss.JoinHorizontal(lipgloss.Top, tabs[0], " ", tabs[1], " ", tabs[2]) + "\n")
	content.WriteString(ansi.Truncate(status, w, "") + "\n")
	var body []string
	for i := 0; i < bodyHeight; i++ {
		if at := i + *offset; at < len(lines) {
			body = append(body, ansi.Truncate(lines[at].text, w-4, ""))
		} else {
			body = append(body, "")
		}
	}
	content.WriteString(m.boxStyle(false).Width(w).Render(strings.Join(body, "\n")) + "\n")
	footer := []string{m.style(" "+m.footerHint(), "muted"), " " + m.notice}
	for i, s := range footer {
		content.WriteString(ansi.Truncate(s, w, ""))
		if i < len(footer)-1 {
			content.WriteByte('\n')
		}
	}
	surface := lipgloss.NewStyle().Width(w)
	if !m.noColor {
		surface = surface.Foreground(lipgloss.Color("#dce6f2"))
	}
	v := tea.NewView(surface.Render(content.String()))
	v.AltScreen, v.MouseMode = true, tea.MouseModeCellMotion
	v.KeyboardEnhancements.ReportAllKeysAsEscapeCodes = true
	v.Cursor = m.nativeCursor(lines, *offset)
	if !m.noColor {
		v.ForegroundColor = lipgloss.Color("#dce6f2")
	}
	return v
}

func (m *model) nativeCursor(lines []line, offset int) *tea.Cursor {
	var input textinput.Model
	var id string
	x := 4
	if m.dialog != nil {
		d := m.dialog
		if !d.editing {
			return nil
		}
		input = d.input
		switch d.kind {
		case "input":
			id = "dialogInput"
		case "multi":
			id, x = "filter", x+ansi.StringWidth("Filter [/]: ")
		case "export":
			id, x = "dialog:0", x+2+ansi.StringWidth("Destination: ")
		default:
			return nil
		}
	} else {
		if m.tab != 0 || m.running() {
			return nil
		}
		id = m.panels[0].focus
		if id != "target" && id != "path" {
			return nil
		}
		input, x = m.inputs[id], x+15
	}
	cursor := input.Cursor()
	if cursor == nil {
		return nil
	}
	for i, line := range lines {
		if line.hasID(id) {
			if i < offset || i >= offset+m.bodyHeight() {
				return nil
			}
			cursor.X += x
			cursor.Y += 6 + i - offset
			return cursor
		}
	}
	return nil
}

func (m *model) footerHint() string {
	if m.dialog != nil {
		if m.dialog.editing && m.dialog.kind != "input" {
			return "Type to edit   Enter return to options   Esc leave input"
		}
		switch m.dialog.kind {
		case "input":
			return "Type to edit   Enter apply   Esc cancel"
		case "help", "inspect":
			return "PgUp/Dn scroll   Enter/Esc return"
		case "multi":
			if m.dialog.control == "apply" || m.dialog.control == "cancel" {
				return "Tab/Shift+Tab focus   Left/Right button   Enter/Space activate   Esc cancel"
			}
			return "Arrows move  Space toggle  Tab buttons  Enter apply  Esc cancel"
		default:
			return "Arrows choose   Space toggle   Enter apply   Esc cancel"
		}
	}
	if m.panels[m.tab].focus == "tabs" {
		return "Left/Right choose tab   Enter open   Tab controls   F1 Help   ^C Quit"
	}
	hint := "Tab focus  Enter action  PgUp/Dn scroll"
	if m.running() {
		hint = "^X Cancel  F8 Simulate result"
	} else if m.tab == 0 && (m.panels[0].focus == "target" || m.panels[0].focus == "path") {
		hint = "Type to edit  Tab next"
	} else if m.tab == 2 {
		hint = "/ Search  n/N match  PgUp/Dn scroll"
	}
	return hint + " | F1 Help F5 Demo F9 State | ^C Quit"
}

func main() {
	noColor := flag.Bool("no-color", false, "Disable colors; retain text focus/status markers")
	scenario := flag.String("scenario", "", "Start with a named F5 scenario")
	snapshot := flag.String("snapshot", "", "Print a noninteractive scenario frame at --size (no terminal required)")
	size := flag.String("size", "100x32", "Initial/snapshot size, for example 80x25")
	flag.Parse()
	m := initial()
	m.noColor = *noColor || os.Getenv("NO_COLOR") != ""
	fmt.Sscanf(*size, "%dx%d", &m.width, &m.height)
	if *snapshot != "" {
		m.noColor = true
		m.preset(*snapshot)
		fmt.Println(ansi.Strip(m.View().Content))
		return
	}
	if *scenario != "" {
		m.scenario = *scenario
	}
	if _, err := tea.NewProgram(m).Run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
