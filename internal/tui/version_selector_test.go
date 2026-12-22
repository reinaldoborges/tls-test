package tui

import (
	"crypto/tls"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestVersionSelectorKeyboardFilteringRetainsHiddenChoices(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	assertControlPaneFitsMinimumTerminal(t, model)
	if view := model.View().Content; !strings.Contains(view, "snapshot") {
		t.Fatalf("known default snapshot not identified: %s", view)
	}

	model, _ = pressControlPaneKey(t, model, '/')
	next, _ := model.Update(tea.PasteMsg{Content: "1.3"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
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
	got := service.config.TLS.Versions
	if len(got) != 1 || got[0] != tls.VersionTLS12 {
		t.Fatalf("hidden version was lost or filtered version remained: %v", got)
	}
}

func TestVersionSelectorPersistsDefaultAndRetainedChoicesWithoutStarting(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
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
	restored, _ = pressControlPaneKey(t, restored, tea.KeyEnter)
	restored, _ = pressControlPaneKey(t, restored, 'e')
	if view := restored.View().Content; !strings.Contains(view, "Selected: 2 / 4") || !strings.Contains(view, "snapshot") {
		t.Fatalf("saved explicit selection not restored: %s", view)
	}
}

func TestVersionSelectorRejectsLegacyWithoutOptIn(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	model, _ = pressControlPaneKey(t, model, ' ')
	if view := model.View().Content; !strings.Contains(view, "require explicit legacy opt-in") || !strings.Contains(view, "Selected: 2 / 4") {
		t.Fatalf("legacy choice was not gated: %s", view)
	}
}

func TestStartRejectsInexpressibleExactHTTPSVersionsBeforeService(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.versionMode, model.versionSelections, model.versionInitialized = "explicit", "1.0,1.3", true
	model.tlsInputs[3].SetValue("yes")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || service.calls != 0 || !strings.Contains(model.validation, "contiguous") {
		t.Fatalf("invalid selection started service or lacked guidance: %q", model.validation)
	}
}
