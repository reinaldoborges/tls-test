package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestCancelledDiscoveryCanBeExported(t *testing.T) {
	service := &discoveryTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/?secret=input")
	model.tlsInputs[7].SetValue("1.2")
	model = switchControlPaneOperation(t, model)
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	batch, ok := command().(tea.BatchMsg)
	if !ok || len(batch) < 2 {
		t.Fatal("focused Start did not schedule discovery")
	}
	done := make(chan tea.Msg, 1)
	go func() { done <- batch[len(batch)-1]() }()
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'x', Mod: tea.ModCtrl})
	next, _ := model.Update(<-done)
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	path := filepath.Join(controlPaneReportTestDirectory(t), "discovery.md")
	next, _ = model.Update(tea.PasteMsg{Content: path})
	model = next.(ControlPaneModel)
	next, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(ControlPaneModel)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"cancelled", "accepted", "[query masked]"} {
		if !strings.Contains(string(data), s) {
			t.Errorf("missing %q: %s", s, data)
		}
	}
	if strings.Contains(string(data), "secret=input") {
		t.Fatalf("query leaked: %s", data)
	}
}
