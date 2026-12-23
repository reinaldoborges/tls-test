package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestExportShowsErrorsAndResetsOptIns(t *testing.T) {
	dir := t.TempDir()
	m := NewModel(&testService{})
	m.input.SetValue("https://original.test/?secret=original")
	next, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = next.(Model)
	next, _ = m.Update(cmd())
	m = next.(Model)
	m.input.SetValue("https://changed.test/")
	next, _ = m.Update(tea.KeyPressMsg{Code: 'e', Mod: tea.ModCtrl})
	m = next.(Model)
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	m = next.(Model)
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	m = next.(Model)
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeySpace})
	m = next.(Model)
	if !m.exportHeaders || m.exportQueries {
		t.Fatal("header opt-in did not toggle independently")
	}
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	m = next.(Model)
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeySpace})
	m = next.(Model)
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	m = next.(Model)
	m.exportInput.SetValue(filepath.Join(dir, "missing", "report.md"))
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = next.(Model)
	if !strings.Contains(m.View().Content, "Export failed:") {
		t.Fatal("filesystem error not shown")
	}
	path := filepath.Join(dir, "report.md")
	m.exportInput.SetValue(path)
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = next.(Model)
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "secret=original") || strings.Contains(string(data), "changed.test") {
		t.Fatalf("snapshot or query opt-in incorrect: %q, %v", data, err)
	}
	next, _ = m.Update(tea.KeyPressMsg{Code: 'e', Mod: tea.ModCtrl})
	m = next.(Model)
	if m.exportQueries || m.exportHeaders {
		t.Fatal("privacy opt-ins persisted across exports")
	}
}
