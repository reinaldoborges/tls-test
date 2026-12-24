package tui

import (
	"reflect"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestDiscoveryUsesExactNoncontiguousSelection(t *testing.T) {
	service := &controlPaneDiscoveryService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.tlsInputs[3].SetValue("yes")
	model.configOperation = testconfig.DiscoveryOperation
	model.setFocus(controlPaneVersionsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	model, _ = pressControlPaneKey(t, model, ' ')
	model, _ = pressControlPaneKey(t, model, '/')
	next, _ := model.Update(tea.PasteMsg{Content: "1.2"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, ' ')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil || service.discoveryCalls != 0 {
		t.Fatalf("unexpected start or service call: %s", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	want := []operation.TLSVersion{operation.TLS10, operation.TLS12}
	if len(service.discoveryConfig.Offers) != 1 ||
		!reflect.DeepEqual(service.discoveryConfig.Offers[0].Versions, want) {
		t.Fatalf("discovery lost exact selections: %+v", service.discoveryConfig)
	}
}

func TestVersionSelectorCancelDiscardsDraft(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.setFocus(controlPaneVersionsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
	if model.versionMode != "" || model.versionSelections != "" {
		t.Fatalf("cancel applied a draft: %q, %q", model.versionMode, model.versionSelections)
	}
}
