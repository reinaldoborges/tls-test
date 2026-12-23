package report_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestExportRequiresOverwriteApprovalAndReportsErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.md")
	if err := report.Export(path, "first", false); err != nil {
		t.Fatal(err)
	}

	if err := report.Export(path, "second", false); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected existing file error, got %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "first" {
		t.Fatalf("unconfirmed overwrite changed file: %q, %v", data, err)
	}
	if err := report.Export(path, "second", true); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil || string(data) != "second" {
		t.Fatalf("confirmed overwrite failed: %q, %v", data, err)
	}
	if err := report.Export(filepath.Join(dir, "missing", "report.md"), "x", false); err == nil {
		t.Fatal("missing directory error was not surfaced")
	}
}

func TestExportOverwriteRestrictsExistingFileBeforeWriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.md")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := report.Export(path, "sensitive report", true); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0077 != 0 {
		t.Fatalf("exported report is accessible to other users: %v", info.Mode().Perm())
	}
}
