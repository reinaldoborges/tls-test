package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestKeyExchangeSelectorUsesSharedModesSearchAndRetainsSelection(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	for model.focus != controlPaneGroupsEditFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.selector == nil || !strings.Contains(model.View().Content, "Mode: default") {
		t.Fatalf("group selector did not open in default mode: %s", model.View().Content)
	}

	model, _ = pressControlPaneKey(t, model, 'e')
	view := strings.Join(strings.Fields(strings.ReplaceAll(ansi.Strip(model.View().Content), "│", " ")), " ")
	if !strings.Contains(view, "choose groups explicitly") {
		t.Fatalf("unknown backend defaults were not explained: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, '/')
	model, _ = pasteControlPaneText(t, model, "X25519MLKEM768")
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, ' ')
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, '/')
	model, _ = pasteControlPaneText(t, model, "MLKEM1024")
	if !strings.Contains(model.View().Content, "Selected: 1 / 8") {
		t.Fatalf("filtering hid or discarded the selected group: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
	if model.selector != nil || model.tlsInputs[5].Value() != "X25519MLKEM768" {
		t.Fatalf("cancelling the filtered selector changed the applied group set: %q", model.tlsInputs[5].Value())
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'd')
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
	if model.groupMode != "explicit" || model.tlsInputs[5].Value() != "X25519MLKEM768" {
		t.Fatal("cancelling a group selector draft changed the active selection")
	}

	model.backend = httpscheck.BackendOpenSSL
	for model.focus != controlPaneGroupsEditFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !model.selector.selected["X25519MLKEM768"] ||
		!strings.Contains(model.View().Content, "unavailable") {
		t.Fatalf("backend change discarded or failed to flag the selected group: %s", model.View().Content)
	}
	model.backend = httpscheck.BackendGo
	model, _ = pressControlPaneKey(t, model, 'd')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.tlsInputs[5].Value() != "default" {
		t.Fatalf("default mode was not applied: %q", model.tlsInputs[5].Value())
	}
	for model.focus != controlPaneGroupsEditFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	if !model.selector.selected["X25519MLKEM768"] {
		t.Fatal("switching back to explicit mode discarded the retained group")
	}
}

func TestKeyExchangeSelectionPersistsInDefaultMode(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.input.SetValue("https://example.test/")
	for model.focus != controlPaneGroupsEditFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	model, _ = pressControlPaneKey(t, model, '/')
	model, _ = pasteControlPaneText(t, model, "X25519MLKEM768")
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, ' ')
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'd')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)

	saved, err := model.Model.configurationForSave()
	if err != nil {
		t.Fatal(err)
	}
	if saved.TLS.GroupMode != "default" || saved.TLS.Groups != "default" ||
		saved.TLS.GroupSelections != "X25519MLKEM768" {
		t.Fatalf("default mode did not preserve the prior explicit selection: %+v", saved.TLS)
	}
	data, err := testconfig.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := testconfig.Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}

	restored := NewControlPaneModel(&controlPaneTestService{})
	restored.applyInputSnapshot(snapshotFromTestConfig(loaded))
	restored.loadGroupSelection()
	for restored.focus != controlPaneGroupsEditFocus {
		restored, _ = pressControlPaneKey(t, restored, tea.KeyTab)
	}
	restored, _ = pressControlPaneKey(t, restored, tea.KeyEnter)
	if !restored.selector.selected["X25519MLKEM768"] ||
		!strings.Contains(restored.View().Content, "Mode: default") {
		t.Fatalf("load did not restore the inactive group selection: %s", restored.View().Content)
	}
	restored, _ = pressControlPaneKey(t, restored, 'e')
	if !restored.selector.selected["X25519MLKEM768"] {
		t.Fatal("explicit mode did not restore the persisted selection")
	}
}

func TestKeyExchangeSelectorMarksTLS13GroupsInactive(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.versionMode, model.versionSelections = "explicit", "1.2"
	for model.focus != controlPaneGroupsEditFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	view := model.View().Content
	if !strings.Contains(view, "X25519MLKEM768") || !strings.Contains(view, "inactive: requires TLS 1.3") {
		t.Fatalf("TLS 1.3-only groups were not marked inactive: %s", view)
	}
}

func TestPolicyUnavailableGroupRemainsSelectedAndCannotStart(t *testing.T) {
	t.Setenv("GODEBUG", "tlskex=pq")
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.groupMode, model.groupSelections = "explicit", "X25519"
	model.tlsInputs[5].SetValue("X25519")
	model.loadGroupSelection()
	for model.focus != controlPaneGroupsEditFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !model.selector.selected["X25519"] || !strings.Contains(model.View().Content, "unavailable") {
		t.Fatalf("local policy discarded or failed to flag the selected group: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || service.calls != 0 || !strings.Contains(model.validation, "local tlskex=pq") {
		t.Fatalf("policy-filtered groups were not rejected before service start: %q", model.validation)
	}
}
