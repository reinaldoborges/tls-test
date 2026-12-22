package tui

import (
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestVersionCategoryDoesNotAcceptHiddenRangeInput(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, '1')
	if model.tlsInputs[0].Value() != "" {
		t.Fatal("typing on version selector edited an invisible range")
	}
}
