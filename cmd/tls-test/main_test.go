package main

import (
	"context"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/tui"
)

type modelTestService struct {
	calls int
}

func (s *modelTestService) Run(_ context.Context, _ httpscheck.Config) httpscheck.Result {
	s.calls++
	return httpscheck.Result{}
}

func TestDefaultModelIsControlPaneAndDoesNotStartRequest(t *testing.T) {
	service := &modelTestService{}
	model := newModel(service)
	pane, ok := model.(tui.ControlPaneModel)
	if !ok {
		t.Fatalf("default model type = %T, want tui.ControlPaneModel", model)
	}
	if service.calls != 0 {
		t.Fatal("constructing the default model started a request")
	}
	for _, expected := range []string{"Configuration", "Execution", "Report"} {
		if !strings.Contains(ansi.Strip(pane.View().Content), expected) {
			t.Errorf("default view omitted %q: %s", expected, pane.View().Content)
		}
	}
	for range 32 {
		if strings.Contains(ansi.Strip(pane.View().Content), "› Start HTTPS test") {
			if service.calls != 0 {
				t.Fatal("navigating the default model started a request")
			}
			return
		}
		next, _ := pane.Update(tea.KeyPressMsg{Code: tea.KeyTab})
		pane = next.(tui.ControlPaneModel)
	}
	t.Fatal("Start was not reachable through keyboard focus")
}
