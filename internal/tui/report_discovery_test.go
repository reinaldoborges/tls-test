package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestCancelledDiscoveryCanBeExported(t *testing.T) {
	m := NewModel(&discoveryTestService{})
	m.input.SetValue("https://example.test/?secret=input")
	m.tlsInputs[7].SetValue("1.2")
	next, cmd := m.Update(tea.KeyPressMsg{Code: 's', Mod: tea.ModCtrl})
	m = next.(Model)
	done := make(chan tea.Msg, 1)
	go func() { done <- cmd() }()
	next, _ = m.Update(tea.KeyPressMsg{Code: 'x', Mod: tea.ModCtrl})
	m = next.(Model)
	next, _ = m.Update(<-done)
	m = next.(Model)
	next, _ = m.Update(tea.KeyPressMsg{Code: 'e', Mod: tea.ModCtrl})
	m = next.(Model)
	path := filepath.Join(t.TempDir(), "discovery.md")
	m.exportInput.SetValue(path)
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = next.(Model)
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
