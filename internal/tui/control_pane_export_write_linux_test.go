//go:build linux

package tui

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/operation"
)

func TestControlPaneReportsActualExportWriteFailure(t *testing.T) {
	if path := os.Getenv("TLS_TEST_TUI_EXPORT_LIMIT_PATH"); path != "" {
		signal.Ignore(syscall.SIGXFSZ)
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 4, Max: 4}); err != nil {
			t.Fatal(err)
		}
		model := NewControlPaneModel(&controlPaneTestService{})
		model.result = &operation.HTTPSResult{}
		model, _ = pressControlPaneKey(t, model, tea.KeyF4)
		model = focusReportExport(t, model)
		model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
		next, _ := model.Update(tea.PasteMsg{Content: path})
		model = next.(ControlPaneModel)
		model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'y'})
		if !strings.Contains(model.View().Content, "Export failed: write: file too large") {
			t.Fatalf("write failure not shown: %s", model.View().Content)
		}
		model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
		model = expandReportSection(t, model, "Outcome")
		if !strings.Contains(model.View().Content, "Outcome:") {
			t.Fatal("write failure discarded report")
		}
		return
	}
	path := filepath.Join(t.TempDir(), "existing.md")
	if err := os.WriteFile(path, []byte("original content"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestControlPaneReportsActualExportWriteFailure$")
	cmd.Env = append(os.Environ(), "TLS_TEST_TUI_EXPORT_LIMIT_PATH="+path)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("write failure subprocess: %v\n%s", err, output)
	}
}
