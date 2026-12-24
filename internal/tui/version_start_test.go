package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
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
	if !service.discoveryConfig.DefaultVersions || len(service.discoveryConfig.Versions) != 0 {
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
	if service.discoveryCalls != 1 || len(service.discoveryConfig.Config.TLS.Groups) != 1 {
		t.Fatalf("discovery was not started: %+v", service.discoveryConfig)
	}
}

func TestExplicitVersionChoicesSurviveUnavailableBackend(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.input.SetValue("https://example.test/")
	model.versionMode, model.versionSelections, model.versionInitialized = "explicit", "1.2", true
	model.backend = httpscheck.BackendOpenSSL
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || !strings.Contains(model.validation, "OpenSSL") {
		t.Fatalf("unavailable backend was not flagged before start: %s", model.validation)
	}
	model.setFocus(controlPaneVersionsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if view := model.View().Content; !strings.Contains(view, "unavailable") || !strings.Contains(view, "Selected: 1 / 4") {
		t.Fatalf("unsupported selection lost or not flagged: %s", view)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
	model.backend = httpscheck.BackendGo
	if model.versionSelections != "1.2" || model.versionMode != "explicit" {
		t.Fatalf("backend switch changed selection: %q %q", model.versionMode, model.versionSelections)
	}
}
