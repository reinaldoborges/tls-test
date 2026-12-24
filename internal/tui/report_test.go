package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/operation"
)

func TestExportWarnsAboutSensitiveReportDetails(t *testing.T) {
	model := NewModel(&testService{})
	model.result = &operation.HTTPSResult{}
	next, _ := model.startExport()
	view := next.(Model).View().Content
	if !strings.Contains(view, "certificate and test details may still contain sensitive data") {
		t.Fatalf("missing sensitivity warning: %s", view)
	}
}

func TestReportExportIsExplicitAndConfirmsOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.md")
	m := NewModel(&testService{})
	m.input.SetValue("https://example.test/?token=secret")
	next, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = next.(Model)
	next, _ = m.Update(cmd())
	m = next.(Model)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("report created without an export action")
	}
	next, _ = m.Update(tea.KeyPressMsg{Code: 'e', Mod: tea.ModCtrl})
	m = next.(Model)
	if !strings.Contains(m.View().Content, "Full headers may contain URL queries") {
		t.Fatalf("missing disclosure warning: %s", m.View().Content)
	}
	m.exportInput.SetValue(path)
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = next.(Model)
	b, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(b), "token=secret") {
		t.Fatalf("unsafe or missing report: %q, %v", b, err)
	}
	next, _ = m.Update(tea.KeyPressMsg{Code: 'e', Mod: tea.ModCtrl})
	m = next.(Model)
	m.exportInput.SetValue(path)
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = next.(Model)
	if !strings.Contains(m.View().Content, "overwrite") {
		t.Fatal("overwrite confirmation missing")
	}
	next, _ = m.Update(tea.KeyPressMsg{Code: 'n'})
	m = next.(Model)
	if !strings.Contains(m.View().Content, "cancelled") {
		t.Fatal("overwrite cancellation missing")
	}
}
