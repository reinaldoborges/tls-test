package tui

import (
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestCipherSelectionRequiresSharedLegacyOptIn(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.versionMode, model.versionSelections = "explicit", "1.2"
	model.cipherMode, model.cipherInitialized = "explicit", true
	model.tlsInputs[2].SetValue("TLS_RSA_WITH_RC4_128_SHA")
	model.tlsInputs[4].SetValue("yes")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || service.calls != 0 || !strings.Contains(model.validation, "opt-in") {
		t.Fatalf("insecure selection bypassed shared opt-in: %s", model.validation)
	}
	model.tlsInputs[3].SetValue("yes")
	model = focusControlPaneStart(t, model)
	model, command = pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("legacy opt-in did not enable selection: %s", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if !service.config.AllowInsecureCiphers {
		t.Fatal("shared legacy opt-in did not reach HTTPS test")
	}
}

func TestVersionSelectorKeyboardFilteringRetainsHiddenChoices(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.versionMode, model.versionSelections, model.versionInitialized = "default", "1.2,1.3", true
	model.setFocus(controlPaneVersionsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	assertControlPaneFitsMinimumTerminal(t, model)
	if view := model.View().Content; !strings.Contains(view, "protocol choices are drafts") {
		t.Fatalf("selector did not explain draft status: %s", view)
	}

	model, _ = pressControlPaneKey(t, model, '/')
	next, _ := model.Update(tea.PasteMsg{Content: "1.3"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, ' ')
	model, _ = pressControlPaneKey(t, model, 'd')
	model, _ = pressControlPaneKey(t, model, 'e')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if service.calls != 0 {
		t.Fatal("selector started networking")
	}
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("start rejected retained selection: %s", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	got := service.config.Offer.Versions
	if len(got) != 1 || got[0] != operation.TLS12 {
		t.Fatalf("hidden version was lost or filtered version remained: %v", got)
	}
}

func TestVersionSelectorPersistsDefaultAndRetainedChoicesWithoutStarting(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.versionMode, model.versionSelections, model.versionInitialized = "default", "1.2,1.3", true
	model.setFocus(controlPaneVersionsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	model, _ = pressControlPaneKey(t, model, 'd')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	path := filepath.Join(t.TempDir(), "selection.json")
	for model.focus != controlPaneSaveFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pasteControlPaneText(t, model, path)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	saved, err := testconfig.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if saved.TLS.VersionMode != "default" || saved.TLS.Versions != "1.2,1.3" {
		t.Fatalf("saved selection: %+v", saved.TLS)
	}
	restored := NewControlPaneModel(service)
	for restored.focus != controlPaneLoadFocus {
		restored, _ = pressControlPaneKey(t, restored, tea.KeyTab)
	}
	restored, _ = pressControlPaneKey(t, restored, tea.KeyEnter)
	restored, _ = pasteControlPaneText(t, restored, path)
	restored, _ = pressControlPaneKey(t, restored, tea.KeyEnter)
	if service.calls != 0 || restored.running {
		t.Fatal("loading started networking")
	}
	restored.setFocus(controlPaneMinimumFocus)
	view := restored.View().Content
	if !strings.Contains(view, "[Unspecified]") ||
		strings.Contains(view, "[Default]") ||
		!strings.Contains(restored.configurationContent(), "Unspecified offers are empty; no backend defaults are assumed.") {
		t.Fatalf("loaded mode was not displayed as an unspecified empty offer: %s", view)
	}
	restored.setFocus(controlPaneVersionsEditFocus)
	restored, _ = pressControlPaneKey(t, restored, tea.KeyEnter)
	if !strings.Contains(restored.View().Content, "[Unspecified]") ||
		!strings.Contains(restored.selectorContent(), "no backend defaults are assumed") {
		t.Fatalf("persisted mode was not shown as Unspecified in the selector: %s", restored.View().Content)
	}
	restored, _ = pressControlPaneKey(t, restored, 'e')
	if view := restored.View().Content; !strings.Contains(view, "Selected: 2 / 4") {
		t.Fatalf("saved explicit selection not restored: %s", view)
	}
}

func TestVersionSelectorRejectsLegacyWithoutOptIn(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.versionMode, model.versionSelections, model.versionInitialized = "default", "1.2,1.3", true
	model.setFocus(controlPaneVersionsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	model, _ = pressControlPaneKey(t, model, ' ')
	if view := model.View().Content; !strings.Contains(view, "require explicit legacy opt-in") || !strings.Contains(view, "Selected: 2 / 4") {
		t.Fatalf("legacy choice was not gated: %s", view)
	}
}

func TestCipherSelectorRetainsFilteredChoicesAndDefaultMode(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.input.SetValue("https://example.test/")
	model.setFocus(controlPaneCipherEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	if view := model.View().Content; !strings.Contains(view, "no backend defaults are assumed") {
		t.Fatalf("unspecified offer must not imply backend defaults: %s", view)
	}
	model, _ = pressControlPaneKey(t, model, '/')
	model, _ = pasteControlPaneText(t, model, "ECDHE_RSA_WITH_AES_128_GCM")
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, ' ')
	model, _ = pressControlPaneKey(t, model, 'd')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	saved, err := model.configurationForSave()
	if err != nil {
		t.Fatal(err)
	}
	if saved.TLS.CipherMode != "default" || saved.TLS.CipherSuites != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" {
		t.Fatalf("cipher selection not retained: %+v", saved.TLS)
	}
}

func TestTLS13CipherSuiteSelectionIsInactiveOutsideTLS13(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.versionMode, model.versionSelections, model.versionInitialized = "explicit", "1.2", true
	model.tls13CipherSuiteMode = "explicit"
	model.tls13CipherSuites = "TLS_AES_128_GCM_SHA256"
	if got := model.tls13CipherSuiteCategoryStatus(); got != "" {
		t.Fatalf("inactive TLS 1.3 selection was flagged: %q", got)
	}
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("inactive selection prevented an HTTPS test: %q", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if len(service.config.Offer.TLS13CipherSuites) != 1 ||
		service.config.Offer.TLS13CipherSuites[0] != operation.CipherSuite("TLS_AES_128_GCM_SHA256") {
		t.Fatalf("inactive selection was not retained: %+v", service.config.Offer)
	}
}

func TestTLS13CipherSuiteSelectionReachesDiscoveryStart(t *testing.T) {
	service := &controlPaneDiscoveryService{
		discoveryResult: operation.DiscoveryResult{
			Observations: []operation.DiscoveryObservation{{
				Version: operation.TLS13, TLS13CipherSuite: operation.CipherSuite("TLS_AES_128_GCM_SHA256"),
				Outcome: operation.DiscoveryLocalLimit,
				Detail:  "No executor is available to assess this protocol offer.",
			}},
		},
	}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.configOperation = testconfig.DiscoveryOperation
	model.versionMode, model.versionSelections, model.versionInitialized = "explicit", "1.2,1.3", true
	model.tls13CipherSuiteMode = "explicit"
	model.tls13CipherSuites = "TLS_AES_128_GCM_SHA256"
	model.tls13CipherSuiteInitialized = true
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil || service.discoveryCalls != 0 {
		t.Fatalf("discovery did not wait for explicit Start: %q", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if service.discoveryCalls != 1 ||
		len(service.discoveryConfig.Offers) != 1 ||
		len(service.discoveryConfig.Offers[0].TLS13CipherSuites) != 1 ||
		service.discoveryConfig.Offers[0].TLS13CipherSuites[0] != operation.CipherSuite("TLS_AES_128_GCM_SHA256") ||
		len(service.discoveryConfig.Offers[0].Versions) != 2 ||
		service.discoveryConfig.Offers[0].Versions[1] != operation.TLS13 {
		t.Fatalf("discovery did not receive the exact TLS 1.3 suite selection: %+v", service.discoveryConfig)
	}
	if model.discovery == nil || len(model.discovery.Observations) != 1 ||
		model.discovery.Observations[0].Outcome != operation.DiscoveryLocalLimit {
		t.Fatalf("discovery local limitation was not retained: %+v", model.discovery)
	}
}
