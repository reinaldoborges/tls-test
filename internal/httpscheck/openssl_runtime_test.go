//go:build linux && cgo && openssl

package httpscheck_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestOpenSSLRuntimeMismatchFailsClosed(t *testing.T) {
	mismatch := os.Getenv("TLS_TEST_EXPECT_RUNTIME_MISMATCH")
	if mismatch == "" {
		t.Skip("requires an intentionally mismatched OpenSSL runtime")
	}
	config := httpscheck.DiscoveryConfig{
		Config:          httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: "https://127.0.0.1:1"},
		DefaultVersions: true,
	}
	result := httpscheck.NewService().Discover(context.Background(), config)
	want := "header/runtime version mismatch"
	if mismatch == "split" {
		want = "different directories"
	}
	if result.Attempted != 0 || !strings.Contains(result.Stopped, want) ||
		!strings.Contains(result.Stopped, "no fallback") {
		t.Fatalf("mismatched runtime did not fail locally: %+v", result)
	}
}
