//go:build linux

package report_test

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestExportReportsWriteFailureAfterTruncation(t *testing.T) {
	if path := os.Getenv("TLS_TEST_EXPORT_LIMIT_PATH"); path != "" {
		signal.Ignore(syscall.SIGXFSZ)
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 4, Max: 4}); err != nil {
			t.Fatal(err)
		}
		err := report.Export(path, "new report is longer than four bytes", true)
		if err == nil || !strings.Contains(err.Error(), "write report") {
			t.Fatalf("expected write error, got %v", err)
		}
		return
	}
	path := filepath.Join(t.TempDir(), "report.md")
	if err := os.WriteFile(path, []byte("original content"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestExportReportsWriteFailureAfterTruncation$")
	cmd.Env = append(os.Environ(), "TLS_TEST_EXPORT_LIMIT_PATH="+path)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("write failure subprocess: %v\n%s", err, output)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "new " {
		t.Fatalf("overwrite did not truncate before failed write: %q, %v", data, err)
	}
}
