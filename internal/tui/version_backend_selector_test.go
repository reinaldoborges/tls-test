package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestUnavailableBackendDoesNotInventDefaultVersionSnapshot(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.backend = httpscheck.BackendOpenSSL
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	view := model.View().Content
	if !strings.Contains(view, "defaults are unknown") || !strings.Contains(view, "required.") || !strings.Contains(view, "Selected: 0 / 4") ||
		strings.Contains(view, "snapshot") || service.calls != 0 {
		t.Fatalf("unavailable backend defaults were assumed: %s", view)
	}
}
