package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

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

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	plain = ansi.Strip(model.View().Content)
	if !strings.Contains(plain, "> * F2 Config") {
		t.Fatalf("plain rendering does not distinguish tab focus from active state: %s", plain)
	}

	model.selectArea(controlPaneReport)
	model.result = &httpscheck.Result{HTTP: httpscheck.HTTPResult{Status: httpscheck.StatusSucceeded}}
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
	model.result = &httpscheck.Result{
		HTTP: httpscheck.HTTPResult{Body: []byte(strings.Repeat("long report content ", 100))},
	}

	x := 2
	for index, tab := range model.renderedTabs() {
		if index == controlPaneReport {
			break
		}
		x += lipgloss.Width(tab)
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
	model.setFocus(controlPaneMinimumFocus)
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
	if !strings.Contains(model.View().Content, "› [ Apply ]") {
		t.Fatalf("Tab did not focus the selector Apply action: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
	if model.selector != nil || model.focus != controlPaneMinimumFocus {
		t.Fatal("cancelling the selector did not restore its launcher focus")
	}
}

func TestCapabilitySelectorFocusScrollsActionsIntoViewAndMouseCancels(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 80, 25
	model.setFocus(controlPaneGroupsFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.selector == nil {
		t.Fatal("key exchange selector did not open")
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	lines := strings.Split(ansi.Strip(model.View().Content), "\n")
	buttonRow := findRenderedRow(t, lines, "› [ Apply ]")
	if buttonRow < 6 || !strings.Contains(lines[buttonRow], "[ Cancel ]") {
		t.Fatalf("focused selector actions were not visible together: %s", model.View().Content)
	}
	cancelColumn := strings.Index(lines[buttonRow], "[ Cancel ]")
	next, _ := model.Update(tea.MouseClickMsg{
		X: cancelColumn + 3, Y: buttonRow, Button: tea.MouseLeft,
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
	saveRow := findRenderedRow(t, lines, "[ Save configuration ]")
	saveColumn := strings.Index(lines[saveRow], "[ Save configuration ]")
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
	cancelRow := findRenderedRow(t, lines, "[ Cancel ]")
	cancelColumn := strings.Index(lines[cancelRow], "[ Cancel ]")
	next, _ = model.Update(tea.MouseClickMsg{
		X: cancelColumn + 3, Y: cancelRow, Button: tea.MouseLeft,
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
	next, _ := model.Update(tea.MouseClickMsg{X: 20, Y: urlRow, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	if model.focus != controlPaneURLFocus {
		t.Fatal("clicking the URL field did not focus it")
	}
	if model.input.Position() != 5 {
		t.Fatalf("clicking the URL field did not place the native cursor: %d", model.input.Position())
	}
	next, _ = model.Update(tea.MouseClickMsg{X: 34, Y: urlRow, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'x', Text: "x"})
	if model.input.Value() != "https://127.0.0.1/x" {
		t.Fatalf("native editing did not insert at the mouse-positioned cursor: %q", model.input.Value())
	}

	model = focusControlPaneStart(t, model)
	lines = strings.Split(ansi.Strip(model.View().Content), "\n")
	startRow := findRenderedRow(t, lines, "[ Start HTTPS test ]")
	startColumn := strings.Index(lines[startRow], "[ Start HTTPS test ]")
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
