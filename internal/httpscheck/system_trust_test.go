package httpscheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmptySystemTrustIsExplicit(t *testing.T) {
	if os.Getenv("TLS_TEST_EMPTY_ROOTS") == "1" {
		result := NewService().Run(context.Background(), Config{URL: "https://127.0.0.1/"})
		if result.Failure == nil || result.Failure.Stage != StageVerification || !strings.Contains(result.Failure.Message, "system trust") {
			t.Fatalf("empty system trust must be reported before connecting: %+v", result)
		}
		server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer server.Close()
		result = NewService().Run(context.Background(), Config{URL: server.URL, SkipVerification: true})
		if result.Failure != nil || result.Verification.Status != StatusUnverified {
			t.Fatalf("verification opt-out should not require system roots: %+v", result)
		}
		return
	}
	dir, err := os.MkdirTemp(".", ".trust-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	cmd := exec.Command(os.Args[0], "-test.run=^TestEmptySystemTrustIsExplicit$")
	cmd.Env = append(os.Environ(), "TLS_TEST_EMPTY_ROOTS=1", "SSL_CERT_FILE="+filepath.Join(dir, "missing"), "SSL_CERT_DIR="+dir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated empty trust test: %v\n%s", err, output)
	}
}
