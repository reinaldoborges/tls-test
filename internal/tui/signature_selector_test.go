package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestSignatureSelectorSearchRetainsHiddenChoicesWithoutStarting(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.signatureMode = "explicit"
	model.signatureSelections = "rsa_pss_rsae_sha256,ed25519"
	model.signatureInitialized = true
	model.tlsInputs[8].SetValue(model.signatureSelections)
	model.setFocus(controlPaneSignatureEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	assertControlPaneFitsMinimumTerminal(t, model)
	model, _ = pressControlPaneKey(t, model, '/')
	model, _ = pasteControlPaneText(t, model, "ed25519")
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, ' ')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)

	if model.signatureMode != "explicit" || model.signatureSelections != "rsa_pss_rsae_sha256" {
		t.Fatalf("search changed hidden selections or failed to apply: mode=%q selections=%q", model.signatureMode, model.signatureSelections)
	}
	if service.calls != 0 {
		t.Fatal("editing signature schemes started networking")
	}

	if service.calls != 0 {
		t.Fatal("editing signature drafts started an operation")
	}
}

func TestSignatureSelectorRetainsChoicesAcrossDefaultMode(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.signatureMode = "explicit"
	model.signatureSelections = "ed25519"
	model.signatureInitialized = true
	model.tlsInputs[8].SetValue("ed25519")
	model.setFocus(controlPaneSignatureEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	assertControlPaneFitsMinimumTerminal(t, model)
	view := model.selectorContent()
	if !strings.Contains(view, "[x] ed25519") || !strings.Contains(view, "not an executability claim") {
		t.Fatalf("selection was lost or neutral draft guidance missing: %s", view)
	}

	model, _ = pressControlPaneKey(t, model, 'd')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.signatureMode != "default" || model.signatureSelections != "ed25519" {
		t.Fatalf("default mode did not retain the explicit selection: %+v", model.Model)
	}
}

func TestSignatureSchemeSettingsSurviveConfigurationPersistenceWithoutStarting(t *testing.T) {
	for _, op := range []testconfig.Operation{testconfig.HTTPSOperation, testconfig.DiscoveryOperation} {
		service := &controlPaneTestService{}
		model := NewControlPaneModel(service)
		model.input.SetValue("https://example.test/")
		model.configOperation = op
		model.signatureMode = "explicit"
		model.signatureSelections = "rsa_pss_rsae_sha256,ed25519"
		model.signatureInitialized = true
		model.tlsInputs[8].SetValue(model.signatureSelections)
		saved := model.inputSnapshot(operation.Offer{}).testConfig(nil)
		data, err := testconfig.Marshal(saved)
		if err != nil {
			t.Fatalf("%s save: %v", op, err)
		}
		loaded, err := testconfig.Unmarshal(data)
		if err != nil {
			t.Fatalf("%s load: %v", op, err)
		}
		restored := NewControlPaneModel(service)
		restored.applyInputSnapshot(snapshotFromTestConfig(loaded))
		if restored.signatureMode != "explicit" ||
			restored.signatureSelections != "rsa_pss_rsae_sha256,ed25519" ||
			restored.configOperation != op {
			t.Fatalf("%s restored mode=%q selections=%q operation=%q",
				op, restored.signatureMode, restored.signatureSelections, restored.configOperation)
		}
		if service.calls != 0 || restored.running {
			t.Fatalf("%s loading started networking", op)
		}
	}
}
