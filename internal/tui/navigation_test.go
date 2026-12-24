package tui

import (
	"regexp"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestExecutionAndSelectionModeUseColorWithPlainFallback(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &operation.HTTPSResult{}
	model.runStarted = time.Now()
	model.selectArea(controlPaneExecution)
	if !strings.Contains(model.View().Content, controlPaneStyles.focused.Render("Report available (F4).")) {
		t.Fatal("execution report availability is not colored")
	}
	model.selectArea(controlPaneConfig)
	model.setFocus(controlPaneVersionsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	for _, mode := range []string{"default", "explicit"} {
		if mode == "explicit" {
			model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'e', Text: "e"})
		}
		selected := "[Unspecified]"
		if mode == "explicit" {
			selected = "[Explicit]"
		}
		if !strings.Contains(model.View().Content, controlPaneStyles.focused.Render(selected)) {
			t.Errorf("selector %s mode is not colored", mode)
		}
	}
	t.Setenv("NO_COLOR", "1")
	if view := model.View().Content; view != ansi.Strip(view) || !strings.Contains(view, "[Explicit]") {
		t.Fatal("selector mode does not have a readable NO_COLOR fallback")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEscape})
	model.selectArea(controlPaneExecution)
	if view := model.View().Content; view != ansi.Strip(view) || !strings.Contains(view, "Report available (F4).") {
		t.Fatal("execution availability does not have a readable NO_COLOR fallback")
	}
}

func TestConfigurationFocusFollowsVisibleOrder(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 200, 80
	model.setFocus(controlPaneOperationFocus)
	labels := []string{
		"Operation:", "HTTPS URL:", "Trust:", "CA PEM file:", "Replace CA from file",
		"TLS versions:", "Edit selections (TLS versions)",
		"Cipher suites ≤1.2:", "Edit selections (cipher suites ≤1.2)",
		"TLS 1.3 cipher suites:", "Edit selections (TLS 1.3 cipher suites)",
		"Key exchange groups:", "Edit selections (key exchange groups)",
		"TLS signature schemes:", "Edit selections (TLS signature schemes)",
		"[ ] Allow legacy TLS", "[ ] Allow insecure cipher suites:", "[ ] Disable hybrid",
		"Configuration file:", "Save configuration", "Load configuration", "Start HTTPS test",
	}
	for _, label := range labels {
		view := ansi.Strip(model.View().Content)
		if !strings.Contains(view, "› "+label) {
			t.Fatalf("expected focus on %q, got:\n%s", label, view)
		}
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	if !model.tabFocus {
		t.Fatal("Tab after the last control did not focus the tab strip")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	if !strings.Contains(ansi.Strip(model.View().Content), "› Operation:") {
		t.Fatal("Tab from the tab strip did not focus the first visible control")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	if !model.tabFocus {
		t.Fatal("Shift+Tab from the first control did not focus the tab strip")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	for i := len(labels) - 1; i >= 0; i-- {
		view := ansi.Strip(model.View().Content)
		if !strings.Contains(view, "› "+labels[i]) {
			t.Fatalf("expected reverse focus on %q, got:\n%s", labels[i], view)
		}
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	}
	if !model.tabFocus {
		t.Fatal("reverse navigation did not return to the tab strip")
	}
}

func TestDiscoveryVersionFieldFollowsSignatureControl(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.configOperation = testconfig.DiscoveryOperation
	model.tlsInputs[7].SetValue("1.2,1.3")
	model.setFocus(controlPaneSignatureFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	if model.focus != controlPaneSignatureEditFocus {
		t.Fatal("signature selection editor was skipped")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	if model.focus != controlPaneDiscoveryVersionsFocus {
		t.Fatal("discovery versions were skipped in the displayed order")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	if model.focus != controlPaneLegacyFocus {
		t.Fatal("discovery versions were not followed by the policy controls")
	}
}

func TestConfigurationButtonsHaveAlignedBorders(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	lines := strings.Split(ansi.Strip(model.configurationContent()), "\n")
	for i, line := range lines {
		if !strings.Contains(line, "Replace CA from file") {
			continue
		}
		if i == 0 || i+1 == len(lines) {
			t.Fatal("button is missing its border")
		}
		top := strings.Index(lines[i-1], "╭")
		left := strings.Index(line, "│")
		bottom := strings.Index(lines[i+1], "╰")
		if top < 0 || top != left || left != bottom {
			t.Fatalf("button border is misaligned:\n%s\n%s\n%s", lines[i-1], line, lines[i+1])
		}
		return
	}
	t.Fatal("CA button not found")
}

func TestFocusedButtonBorderRemainsVisibleAtMinimumSize(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 80, 25
	for _, button := range []struct {
		focus int
		label string
	}{
		{controlPaneCAReplaceFocus, "Replace CA from file"},
		{controlPaneStartFocus, "Start HTTPS test"},
		{controlPaneSaveFocus, "Save configuration"},
		{controlPaneLoadFocus, "Load configuration"},
	} {
		model.setFocus(button.focus)
		lines := strings.Split(ansi.Strip(model.View().Content), "\n")
		row := findRenderedRow(t, lines, button.label)
		if row == 0 || row+1 >= len(lines) ||
			!strings.Contains(lines[row-1], "╭─") || !strings.Contains(lines[row+1], "╰─") ||
			!strings.Contains(lines[row+1], "╯") {
			t.Fatalf("focused %q button border is clipped: %s", button.label, model.View().Content)
		}
	}
}

func TestConfigurationUsesColorForFocusedFieldAndHeadings(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.setFocus(controlPaneOperationFocus)
	lines := strings.Split(model.configurationContent(), "\n")
	color := regexp.MustCompile(`\x1b\[[0-9;]*(3[0-7]|9[0-7]|38;[0-9;]+)m`)
	for _, text := range []string{"Configuration", "Operation:"} {
		found := false
		for _, line := range lines {
			if strings.Contains(ansi.Strip(line), text) && color.MatchString(line) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s has no color", text)
		}
	}
}

func TestConfigurationNoColorKeepsFocusVisible(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	model := NewControlPaneModel(&controlPaneTestService{})
	model.setFocus(controlPaneOperationFocus)
	view := model.View().Content
	if strings.Contains(view, "\x1b[") || !strings.Contains(view, "› Operation:") {
		t.Fatalf("no-color view lost its focus marker or contains styles: %q", view)
	}
}

func TestConfigurationInheritsTerminalBackground(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	view := model.View()
	if view.BackgroundColor != nil || strings.Contains(view.Content, "\x1b[48;") {
		t.Fatal("configuration overrides the terminal background")
	}
}

func TestConfigurationUsesPrototypeSectionsAndActionLabels(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 200, 100
	view := ansi.Strip(model.View().Content)
	sections := []string{"Test / target", "Trust", "TLS offers", "Policy options", "Configuration / actions"}
	last := -1
	for _, section := range sections {
		index := strings.Index(view, section)
		if index <= last {
			t.Fatalf("section %q missing or out of order:\n%s", section, view)
		}
		last = index
	}
	for _, action := range []string{"Replace CA from file", "Save configuration", "Load configuration", "Start HTTPS test"} {
		if !strings.Contains(view, action) || strings.Contains(view, "[ "+action+" ]") {
			t.Errorf("action %q is missing or has redundant brackets:\n%s", action, view)
		}
	}
	if !strings.Contains(view, "[Unspecified]  Explicit") || strings.Contains(view, "[Explicit]") {
		t.Errorf("unspecified and explicit modes are not visibly segmented:\n%s", view)
	}
}

func TestConfigurationInputUsesNativeCursor(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 100, 40
	model.setFocus(controlPaneURLFocus)
	view := model.View()
	if view.Cursor == nil {
		t.Fatal("focused URL input does not expose a native terminal cursor")
	}
	lines := strings.Split(ansi.Strip(view.Content), "\n")
	row := findRenderedRow(t, lines, "HTTPS URL:")
	index := strings.Index(lines[row], "https://example.test/")
	if index < 0 || view.Cursor.Y != row || view.Cursor.X != ansi.StringWidth(lines[row][:index]) {
		t.Fatalf("URL cursor is not at the input position: %+v", view.Cursor)
	}
	model.setFocus(controlPaneTrustFocus)
	if view = model.View(); view.Cursor != nil {
		t.Fatal("cursor remained visible on a non-input control")
	}
}

func TestClickingURLAfterTabFocusRestoresEditingAndCursor(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.input.SetValue("https://example.test/abc")
	for range 10 {
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
		if model.tabFocus {
			break
		}
	}
	if !model.tabFocus {
		t.Fatal("Shift+Tab did not reach the tab strip")
	}
	lines := strings.Split(ansi.Strip(model.View().Content), "\n")
	row := findRenderedRow(t, lines, "HTTPS URL:")
	index := strings.Index(lines[row], "https://example.test/abc")
	if index < 0 {
		t.Fatal("URL field is not visible")
	}
	x := ansi.StringWidth(lines[row][:index]) + len("https://example.test/abc")
	next, _ := model.Update(tea.MouseClickMsg{X: x, Y: row, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	if model.View().Cursor == nil {
		t.Fatal("clicking the URL after tab focus did not restore its cursor")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyLeft})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'X', Text: "X"})
	if model.input.Value() != "https://example.test/abXc" {
		t.Fatalf("Left was not delivered to the URL field: %q", model.input.Value())
	}
}

func TestReturningFromTabStripWithKeyboardRestoresFormFocus(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.input.SetValue("https://example.test/")
	model.input.CursorEnd()
	for range 3 {
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyDown})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyDown})
	if model.View().Cursor == nil {
		t.Fatal("moving from the tab strip to the URL field did not restore its cursor")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyLeft})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'X', Text: "X"})
	if model.input.Value() != "https://example.testX/" {
		t.Fatalf("Left was not delivered to the URL field: %q", model.input.Value())
	}
}

func TestConfigurationMouseEditingUsesHorizontallyScrolledText(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	next, _ := model.Update(tea.WindowSizeMsg{Width: 80, Height: 25})
	model = next.(ControlPaneModel)
	model.input.SetValue("https://" + strings.Repeat("a", 70) + "xyz")
	model.input.CursorEnd()
	lines := strings.Split(ansi.Strip(model.View().Content), "\n")
	row := findRenderedRow(t, lines, "xyz")
	index := strings.Index(lines[row], "xyz")
	x := ansi.StringWidth(lines[row][:index]) + 1
	next, _ = model.Update(tea.MouseClickMsg{X: x, Y: row, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'Q', Text: "Q"})
	if !strings.HasSuffix(model.input.Value(), "xQyz") {
		t.Fatalf("mouse editing ignored horizontal scrolling: %q", model.input.Value())
	}
}

func TestSelectorFilterUsesNativeCursor(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.setFocus(controlPaneVersionsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, '/')
	view := model.View()
	if view.Cursor == nil {
		t.Fatal("selector filter does not expose a native cursor")
	}
	lines := strings.Split(ansi.Strip(view.Content), "\n")
	row := findRenderedRow(t, lines, "type to filter choices")
	index := strings.Index(lines[row], "type to filter choices")
	if view.Cursor.Y != row || view.Cursor.X != ansi.StringWidth(lines[row][:index]) {
		t.Fatalf("filter cursor is misplaced: %+v", view.Cursor)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	if model.View().Cursor != nil {
		t.Fatal("filter cursor remained visible after leaving the field")
	}
}

func TestSelectorMouseEditingUsesHorizontallyScrolledFilter(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.setFocus(controlPaneVersionsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, '/')
	next, _ := model.Update(tea.PasteMsg{Content: strings.Repeat("a", 70) + "xyz"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	lines := strings.Split(ansi.Strip(model.View().Content), "\n")
	row := findRenderedRow(t, lines, "xyz")
	index := strings.Index(lines[row], "xyz")
	x := ansi.StringWidth(lines[row][:index]) + 1
	next, _ = model.Update(tea.MouseClickMsg{X: x, Y: row, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'Q', Text: "Q"})
	if !strings.HasSuffix(model.selector.query, "xQyz") {
		t.Fatalf("filter click ignored horizontal scrolling: %q", model.selector.query)
	}
}

func TestOfferEditorButtonCanBeActivatedByMouse(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.setFocus(controlPaneVersionsEditFocus)
	lines := strings.Split(ansi.Strip(model.View().Content), "\n")
	row := findRenderedRow(t, lines, "Edit selections (TLS versions)")
	index := strings.Index(lines[row], "Edit selections")
	left := strings.LastIndex(lines[row][:index], "│")
	if left < 0 || row == 0 {
		t.Fatal("editor button border is missing")
	}
	x := ansi.StringWidth(lines[row][:left]) + 1
	next, _ := model.Update(tea.MouseClickMsg{X: x, Y: row - 1, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	if model.selector == nil || model.selector.kind != "versions" {
		t.Fatal("clicking the Edit selections button border did not open the version editor")
	}
}

func TestOfferEditorCancelReturnsToItsButtonWithoutRevertingMode(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.setFocus(controlPaneMinimumFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	if model.focus != controlPaneVersionsEditFocus {
		t.Fatal("Tab did not reach the version editor action")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.selector != nil || model.focus != controlPaneVersionsEditFocus ||
		model.versionMode != "explicit" {
		t.Fatal("Cancel did not retain the draft mode and restore editor-button focus")
	}
	if !strings.Contains(ansi.Strip(model.View().Content), "› Edit selections (TLS versions)") {
		t.Fatal("editor-button focus was not scrolled into view after Cancel")
	}
}

func TestAdjacentConfigurationButtonBordersHaveSeparateMouseTargets(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.setFocus(controlPaneLoadFocus)
	lines := strings.Split(ansi.Strip(model.View().Content), "\n")
	row := findRenderedRow(t, lines, "Load configuration")
	index := strings.Index(lines[row], "Load configuration")
	left := strings.LastIndex(lines[row][:index], "│")
	if left < 0 || row == 0 {
		t.Fatal("Load button border is missing")
	}
	x := ansi.StringWidth(lines[row][:left]) + 1
	next, _ := model.Update(tea.MouseClickMsg{X: x, Y: row - 1, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	if model.persistence.mode != persistenceLoadPath {
		t.Fatal("clicking the Load border did not activate Load")
	}
}

func TestControlPaneTabsSupportFunctionKeysAndFocusedKeyboardNavigation(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	view := model.View()
	if !view.AltScreen || view.MouseMode != tea.MouseModeCellMotion {
		t.Fatal("the production pane does not enable full-screen mouse interaction")
	}

	for _, label := range []string{"F2 Config", "F3 Execution", "F4 Report"} {
		if !strings.Contains(view.Content, label) {
			t.Fatalf("tab strip is missing %q: %s", label, view.Content)
		}
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	if model.area != controlPaneConfig {
		t.Fatal("the conflicting Alt tab binding still switches screens")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF3})
	if model.area != controlPaneExecution {
		t.Fatal("F3 did not select Execution")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	if model.area != controlPaneReport {
		t.Fatal("F4 did not select Report")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF2})
	if model.area != controlPaneConfig {
		t.Fatal("F2 did not select Config")
	}

	model.setFocus(controlPaneOperationFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	if !strings.Contains(model.View().Content, "TABS FOCUSED") {
		t.Fatalf("Shift+Tab did not focus the tab strip distinctly: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyRight})
	if model.area != controlPaneConfig {
		t.Fatal("moving the tab-strip heading changed screens before activation")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	if model.area != controlPaneExecution {
		t.Fatal("Enter did not activate the highlighted tab")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab})
	if model.area != controlPaneExecution {
		t.Fatal("plain Tab switched screens instead of moving focus")
	}
}

func TestPlainTextKeepsTabFocusAndOutcomesDistinct(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 80, 25
	plain := ansi.Strip(model.View().Content)
	if !strings.Contains(plain, "* F2 Config") {
		t.Fatalf("plain rendering does not mark the active tab: %s", plain)
	}

	model.setFocus(controlPaneOperationFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	plain = ansi.Strip(model.View().Content)
	if !strings.Contains(plain, "> * F2 Config") {
		t.Fatalf("plain rendering does not distinguish tab focus from active state: %s", plain)
	}

	model.selectArea(controlPaneReport)
	model.result = &operation.HTTPSResult{HTTP: operation.HTTPResponse{Status: operation.StatusSucceeded}}
	model = expandReportSection(t, model, "Outcome")
	plain = ansi.Strip(model.View().Content)
	if !strings.Contains(plain, "Outcome: HTTPS test completed") {
		t.Fatalf("plain rendering omitted the report outcome: %s", plain)
	}
}

func TestPageKeysScrollTheActivePaneWithoutChangingFocus(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.catalog = true
	model.setFocus(controlPaneGroupsFocus)
	focus := model.focus
	initialScroll := model.configScroll
	model, _ = pressControlPaneKey(t, model, tea.KeyPgDown)
	if model.configScroll == initialScroll || model.focus != focus {
		t.Fatalf("PageDown did not scroll Config independently of focus: scroll=%d focus=%d",
			model.configScroll, model.focus)
	}
}

func TestControlPaneMouseSelectsTabsAndWheelScrollKeepsKeyboardFocus(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &operation.HTTPSResult{
		HTTP: operation.HTTPResponse{Body: []byte(strings.Repeat("long report content ", 100))},
	}

	x := 2
	for index, tab := range model.renderedTabs() {
		if index == controlPaneReport {
			break
		}
		x += lipgloss.Width(tab) + 1
	}
	next, _ := model.Update(tea.MouseClickMsg{X: x + 1, Y: 2, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	if model.area != controlPaneReport {
		t.Fatal("clicking the Report tab did not select it")
	}

	focus := model.focus
	next, _ = model.Update(tea.MouseWheelMsg{X: 40, Y: 8, Button: tea.MouseWheelDown})
	model = next.(ControlPaneModel)
	if model.reportScroll == 0 || model.focus != focus {
		t.Fatalf("wheel did not scroll the report independently of keyboard focus: scroll=%d focus=%d",
			model.reportScroll, model.focus)
	}
}

func TestCapabilitySelectorCapturesTabSwitchAndRestoresLauncherFocus(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.setFocus(controlPaneVersionsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.selector == nil {
		t.Fatal("TLS version selector did not open")
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyF4)
	if model.area != controlPaneConfig || model.selector == nil {
		t.Fatal("a tab-switch key bypassed the active selector")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	if !strings.Contains(model.View().Content, "› Apply") {
		t.Fatalf("Tab did not focus the selector Apply action: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
	if model.selector != nil || model.focus != controlPaneVersionsEditFocus {
		t.Fatal("cancelling the selector did not restore its launcher focus")
	}
}

func TestCapabilitySelectorFocusScrollsActionsIntoViewAndMouseCancels(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 80, 25
	model.setFocus(controlPaneGroupsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.selector == nil {
		t.Fatal("key exchange selector did not open")
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	lines := strings.Split(ansi.Strip(model.View().Content), "\n")
	buttonRow := findRenderedRow(t, lines, "› Apply")
	if buttonRow < 6 || !strings.Contains(lines[buttonRow], "Cancel") {
		t.Fatalf("focused selector actions were not visible together: %s", model.View().Content)
	}
	cancelIndex := strings.Index(lines[buttonRow], "Cancel")
	cancelColumn := ansi.StringWidth(lines[buttonRow][:cancelIndex])
	next, _ := model.Update(tea.MouseClickMsg{
		X: cancelColumn + 1, Y: buttonRow, Button: tea.MouseLeft,
	})
	model = next.(ControlPaneModel)
	if model.selector != nil || model.groupMode == "explicit" {
		t.Fatal("clicking selector Cancel did not discard the staged selection")
	}
}

func TestPersistenceAndExportDialogsCaptureMouseClicks(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 80, 25
	model.setFocus(controlPaneSaveFocus)
	lines := strings.Split(ansi.Strip(model.View().Content), "\n")
	saveRow := findRenderedRow(t, lines, "Save configuration")
	saveColumn := strings.Index(lines[saveRow], "Save configuration")
	next, _ := model.Update(tea.MouseClickMsg{
		X: saveColumn + 3, Y: saveRow, Button: tea.MouseLeft,
	})
	model = next.(ControlPaneModel)
	if model.persistence.mode != persistenceSavePath {
		t.Fatal("clicking Save did not open the configuration path dialog")
	}
	next, _ = model.Update(tea.MouseClickMsg{X: 45, Y: 2, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	if model.area != controlPaneConfig || model.persistence.mode != persistenceSavePath {
		t.Fatal("a tab click escaped the active persistence dialog")
	}
	lines = strings.Split(ansi.Strip(model.View().Content), "\n")
	pathRow := findRenderedRow(t, lines, "Configuration file:")
	next, _ = model.Update(tea.MouseClickMsg{X: 30, Y: pathRow, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	if model.persistence.mode != persistenceSavePath {
		t.Fatal("clicking the configuration path dismissed its dialog")
	}

	model = NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 80, 25
	model.selectArea(controlPaneReport)
	model.exporting, model.exportConfirm = true, true
	model.exportMessage = "Destination exists. Confirm overwrite? (y/n)"
	lines = strings.Split(ansi.Strip(model.View().Content), "\n")
	cancelRow := findRenderedRow(t, lines, "Cancel")
	cancelIndex := strings.Index(lines[cancelRow], "Cancel")
	cancelColumn := ansi.StringWidth(lines[cancelRow][:cancelIndex])
	next, _ = model.Update(tea.MouseClickMsg{
		X: cancelColumn + 1, Y: cancelRow, Button: tea.MouseLeft,
	})
	model = next.(ControlPaneModel)
	if model.exporting || model.area != controlPaneReport ||
		model.exportMessage != "Export cancelled; existing file unchanged." {
		t.Fatalf("clicking Export Cancel left exporting=%t area=%d message=%q: %s",
			model.exporting, model.area, model.exportMessage, model.View().Content)
	}
}

func TestContextualHelpCapturesNavigationAndEscRestoresSelectedTab(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.selectArea(controlPaneReport)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF1})
	if !strings.Contains(ansi.Strip(model.View().Content), "Shortcut help") {
		t.Fatalf("F1 did not open contextual shortcut help: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF2})
	if model.area != controlPaneReport {
		t.Fatal("tab-switch key escaped the active help dialog")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
	if strings.Contains(ansi.Strip(model.View().Content), "Shortcut help") || model.area != controlPaneReport {
		t.Fatal("Esc did not dismiss help while retaining the selected tab")
	}
}

func TestControlPaneMouseCanFocusAFieldAndActivateStart(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 80, 25
	model.input.SetValue("https://127.0.0.1/")

	lines := strings.Split(ansi.Strip(model.View().Content), "\n")
	urlRow := findRenderedRow(t, lines, "HTTPS URL:")
	urlIndex := strings.Index(lines[urlRow], model.input.Prompt)
	inputStart := ansi.StringWidth(lines[urlRow][:urlIndex]) + ansi.StringWidth(model.input.Prompt)
	next, _ := model.Update(tea.MouseClickMsg{X: inputStart + 5, Y: urlRow, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	if model.focus != controlPaneURLFocus {
		t.Fatal("clicking the URL field did not focus it")
	}
	if model.input.Position() != 5 {
		t.Fatalf("clicking the URL field did not place the native cursor: %d", model.input.Position())
	}
	next, _ = model.Update(tea.MouseClickMsg{X: inputStart + len(model.input.Value()), Y: urlRow, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'x', Text: "x"})
	if model.input.Value() != "https://127.0.0.1/x" {
		t.Fatalf("native editing did not insert at the mouse-positioned cursor: %q", model.input.Value())
	}

	model = focusControlPaneStart(t, model)
	lines = strings.Split(ansi.Strip(model.View().Content), "\n")
	startRow := findRenderedRow(t, lines, "Start HTTPS test")
	startColumn := strings.Index(lines[startRow], "Start HTTPS test")
	next, command := model.Update(tea.MouseClickMsg{
		X: startColumn + 3, Y: startRow, Button: tea.MouseLeft,
	})
	model = next.(ControlPaneModel)
	if command == nil || !model.running || model.area != controlPaneExecution {
		t.Fatal("clicking Start did not begin execution")
	}
}

func findRenderedRow(t *testing.T, lines []string, text string) int {
	t.Helper()
	for index, line := range lines {
		if strings.Contains(line, text) {
			return index
		}
	}
	t.Fatalf("rendered frame is missing %q", text)
	return -1
}
