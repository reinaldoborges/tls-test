package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestSignatureSelectorSearchRetainsHiddenChoicesAndBlocksUnsupportedStart(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.signatureMode = "explicit"
	model.signatureSelections = "rsa_pss_rsae_sha256,ed25519"
	model.signatureInitialized = true
	model.tlsInputs[8].SetValue(model.signatureSelections)
	model.setFocus(controlPaneSignatureFocus)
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

	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || service.calls != 0 || !strings.Contains(model.validation, "Go") {
		t.Fatalf("unsupported explicit offer was not blocked before start: validation=%q calls=%d", model.validation, service.calls)
	}
}

func TestSignatureSelectorRetainsChoicesAcrossBackendAndDefaultMode(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.signatureMode = "explicit"
	model.signatureSelections = "ed25519"
	model.signatureInitialized = true
	model.tlsInputs[8].SetValue("ed25519")
	model.backend = "openssl"
	model.setFocus(controlPaneSignatureFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	assertControlPaneFitsMinimumTerminal(t, model)
	view := model.View().Content
	if !strings.Contains(view, "[x] ed25519") || !strings.Contains(view, "backend unavailable") {
		t.Fatalf("selection was lost or unsupported backend not flagged: %s", view)
	}

	model, _ = pressControlPaneKey(t, model, 'd')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.signatureMode != "default" || model.signatureSelections != "ed25519" {
		t.Fatalf("default mode did not retain the explicit selection: %+v", model.Model)
	}
}

func TestExplicitSignatureSchemesBlockDiscoveryBeforeService(t *testing.T) {
	service := &controlPaneDiscoveryService{}
	model := NewControlPaneModel(service)
	model.configOperation = testconfig.DiscoveryOperation
	model.input.SetValue("https://example.test/")
	model.signatureMode = "explicit"
	model.signatureSelections = "ed25519"
	model.signatureInitialized = true
	model.tlsInputs[8].SetValue("ed25519")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || service.discoveryCalls != 0 || !strings.Contains(model.validation, "Go") {
		t.Fatalf("unsupported signature discovery started service or lacked local guidance: validation=%q discoveries=%d",
			model.validation, service.discoveryCalls)
	}
}

func TestSignatureSchemeSettingsSurviveConfigurationPersistenceWithoutStarting(t *testing.T) {
	for _, backend := range []httpscheck.Backend{httpscheck.BackendGo, httpscheck.BackendOpenSSL} {
		for _, operation := range []testconfig.Operation{testconfig.HTTPSOperation, testconfig.DiscoveryOperation} {
			service := &controlPaneTestService{}
			model := NewControlPaneModel(service)
			model.input.SetValue("https://example.test/")
			model.backend = backend
			model.configOperation = operation
			model.signatureMode = "explicit"
			model.signatureSelections = "rsa_pss_rsae_sha256,ed25519"
			model.signatureInitialized = true
			model.tlsInputs[8].SetValue(model.signatureSelections)
			saved := model.inputSnapshot(httpscheck.TLSOptions{}).testConfig(nil)
			data, err := testconfig.Marshal(saved)
			if err != nil {
				t.Fatalf("%s/%s save: %v", backend, operation, err)
			}
			loaded, err := testconfig.Unmarshal(data)
			if err != nil {
				t.Fatalf("%s/%s load: %v", backend, operation, err)
			}
			restored := NewControlPaneModel(service)
			restored.applyInputSnapshot(snapshotFromTestConfig(loaded))
			if restored.signatureMode != "explicit" ||
				restored.signatureSelections != "rsa_pss_rsae_sha256,ed25519" ||
				restored.backend != backend || restored.configOperation != operation {
				t.Fatalf("%s/%s restored mode=%q selections=%q backend=%q operation=%q",
					backend, operation, restored.signatureMode, restored.signatureSelections, restored.backend, restored.configOperation)
			}
			if service.calls != 0 || restored.running {
				t.Fatalf("%s/%s loading started networking", backend, operation)
			}
		}
	}
}
