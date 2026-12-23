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

func TestOpenSSLRuntimeMustMatchApplicationPrivateDirectory(t *testing.T) {
	t.Setenv("TLS_TEST_PRIVATE_OPENSSL_DIR", t.TempDir())
	err := httpscheck.ValidateBackend(httpscheck.BackendOpenSSL)
	if err == nil || !strings.Contains(err.Error(), "do not match application-private directory") {
		t.Fatalf("OpenSSL runtime outside the application bundle was not rejected: %v", err)
	}
}

func TestOpenSSLRuntimeDiagnosticsReportsLoadedIdentityAndChecks(t *testing.T) {
	info, err := httpscheck.OpenSSLRuntimeDiagnostics()
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"OpenSSL 3.5.",
		"libssl:",
		"libcrypto:",
		"default provider available",
		"legacy provider load self-test passed",
		"configured TLS bounds:",
		"trusted certificates loaded:",
		"peer-signature-name self-test passed",
	} {
		if !strings.Contains(info, expected) {
			t.Errorf("diagnostics omitted %q: %s", expected, info)
		}
	}
}
