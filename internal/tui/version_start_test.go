package tui

import (
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestDefaultVersionDiscoveryStartsWithDefaultOffer(t *testing.T) {
	service := &controlPaneDiscoveryService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.configOperation = testconfig.DiscoveryOperation
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("default discovery did not start: %s", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if len(service.discoveryConfig.Offers) != 1 || len(service.discoveryConfig.Offers[0].Versions) != 0 {
		t.Fatalf("default discovery was enumerated: %+v", service.discoveryConfig)
	}
}

func TestDiscoveryStartsWithInapplicableSuiteVersionCombination(t *testing.T) {
	service := &controlPaneDiscoveryService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.configOperation = testconfig.DiscoveryOperation
	model.versionMode, model.versionSelections, model.versionInitialized = "explicit", "1.1", true
	model.tlsInputs[3].SetValue("yes")
	model.tlsInputs[2].SetValue("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("inapplicable combination prevented discovery: %s", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if service.discoveryCalls != 1 {
		t.Fatalf("discovery was not started: %+v", service.discoveryConfig)
	}
}

func TestDiscoveryStartsWithInapplicableGroupVersionCombination(t *testing.T) {
	service := &controlPaneDiscoveryService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.configOperation = testconfig.DiscoveryOperation
	model.versionMode, model.versionSelections, model.versionInitialized = "explicit", "1.2", true
	model.groupMode, model.groupSelections = "explicit", "X25519MLKEM768"
	model.tlsInputs[5].SetValue("X25519MLKEM768")
	model.defaultGroupSelected = false
	model.selectedGroups[4] = true
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("inapplicable group prevented discovery: %s", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if service.discoveryCalls != 1 || len(service.discoveryConfig.Offers) != 1 ||
		len(service.discoveryConfig.Offers[0].Groups) != 1 {
		t.Fatalf("discovery was not started: %+v", service.discoveryConfig)
	}
}
