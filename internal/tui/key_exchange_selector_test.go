package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestSelectorMouseCanChooseUnspecifiedOffer(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = controlPaneMinimumWidth, controlPaneMinimumHeight
	model.setFocus(controlPaneGroupsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	lines := strings.Split(ansi.Strip(model.visibleAreaContent(max(4, model.height-9), model.width-4)), "\n")
	row := -1
	for index, line := range lines {
		if strings.Contains(line, "Mode:") && strings.Contains(line, "Unspecified") {
			row = index
			break
		}
	}
	if row < 0 {
		t.Fatalf("selector mode choice was not rendered: %s", model.selectorContent())
	}
	line := lines[row]
	x := 2 + ansi.StringWidth(line[:strings.Index(line, "Unspecified")]) + 1
	next, _ := model.Update(tea.MouseClickMsg{X: x, Y: 6 + row, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	if model.selector == nil || model.selector.mode != "default" {
		t.Fatalf("clicking Unspecified did not choose an empty offer: %+v", model.selector)
	}
}

func TestKeyExchangeSelectorUsesSharedModesSearchAndRetainsSelection(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	for model.focus != controlPaneGroupsEditFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.selector == nil || !strings.Contains(model.View().Content, "[Unspecified]") {
		t.Fatalf("group selector did not open in default mode: %s", model.View().Content)
	}

	model, _ = pressControlPaneKey(t, model, 'e')
	if !strings.Contains(model.selectorContent(), "no backend defaults are assumed") {
		t.Fatalf("selector did not explain unspecified offers: %s", model.selectorContent())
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

	for model.focus != controlPaneGroupsFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyLeft)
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
		!strings.Contains(restored.View().Content, "[Unspecified]") {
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

func TestGroupDraftRemainsSelectedWhenNoExecutorIsAvailable(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModelWithAvailability(service, OperationAvailability{})
	model.input.SetValue("https://example.test/")
	model.groupMode, model.groupSelections = "explicit", "X25519"
	model.tlsInputs[5].SetValue("X25519")
	model.loadGroupSelection()
	for model.focus != controlPaneGroupsEditFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !model.selector.selected["X25519"] || !strings.Contains(model.selectorContent(), "not an executability claim") {
		t.Fatalf("selected group draft was discarded or misrepresented: %s", model.selectorContent())
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || service.calls != 0 || !strings.Contains(model.validation, "No backend is available") {
		t.Fatalf("unavailable Start invoked the executor or lacked guidance: %q", model.validation)
	}
}
