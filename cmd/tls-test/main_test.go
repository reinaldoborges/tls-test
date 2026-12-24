package main

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/reinaldoborges/tls-test/internal/tui"
)

func TestDefaultModelIsControlPaneAndDoesNotStartRequest(t *testing.T) {
	model := newModel()
	pane, ok := model.(tui.ControlPaneModel)
	if !ok {
		t.Fatalf("default model type = %T, want tui.ControlPaneModel", model)
	}
	for _, expected := range []string{"Configuration", "Execution", "Report"} {
		if !strings.Contains(ansi.Strip(pane.View().Content), expected) {
			t.Errorf("default view omitted %q: %s", expected, pane.View().Content)
		}
	}
	for range 32 {
		if strings.Contains(ansi.Strip(pane.View().Content), "› Start HTTPS test") {
			next, command := pane.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
			if command != nil {
				t.Fatal("unavailable production operation emitted an execution command")
			}
			pane = next.(tui.ControlPaneModel)
			if !strings.Contains(pane.View().Content, "No backend is available") {
				t.Fatal("unavailable operation was not explained")
			}
			return
		}
		next, _ := pane.Update(tea.KeyPressMsg{Code: tea.KeyTab})
		pane = next.(tui.ControlPaneModel)
	}
	t.Fatal("Start was not reachable through keyboard focus")
}
