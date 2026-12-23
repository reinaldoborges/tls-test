package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestHTTPSVersionSelectionRequiresAtLeastOneVersion(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.versionMode, model.versionInitialized = "explicit", true
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || service.calls != 0 || !strings.Contains(model.validation, "TLS version") ||
		strings.Contains(model.validation, "discovery") {
		t.Fatalf("missing version guidance: %q", model.validation)
	}
}
