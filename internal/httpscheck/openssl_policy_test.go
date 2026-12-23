//go:build linux && cgo && openssl

package httpscheck_test

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestOpenSSLInvalidProviderConfigurationFailsClosed(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "openssl.cnf")
	config := "config_diagnostics = 1\nopenssl_conf = init\n[init]\nproviders = providers\n" +
		"[providers]\nmissing = missing\n[missing]\nactivate = 1\nmodule = " + filepath.Join(dir, "missing.so") + "\n"
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenSSLInvalidProviderChild$")
	cmd.Env = append(os.Environ(), "OPENSSL_CONF="+path, "TLS_TEST_OPENSSL_POLICY_URL=https://"+listener.Addr().String())
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("provider child: %v\n%s", err, output)
	}
	_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond))
	conn, err := listener.Accept()
	if err == nil {
		conn.Close()
		t.Fatal("invalid provider configuration reached the peer")
	}
}

func TestOpenSSLInvalidProviderChild(t *testing.T) {
	url := os.Getenv("TLS_TEST_OPENSSL_POLICY_URL")
	if url == "" {
		t.Skip("provider configuration supplied by parent")
	}
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: url}, DefaultVersions: true,
	})
	if result.Attempted != 0 || !strings.Contains(result.Stopped, "OpenSSL") || !strings.Contains(result.Stopped, "no fallback") {
		t.Fatalf("invalid OpenSSL provider configuration did not fail locally: %+v", result)
	}
	run := httpscheck.NewService().Run(context.Background(), httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: url})
	if run.Failure == nil || run.Failure.Stage != httpscheck.StageInput ||
		!strings.Contains(run.Failure.Message, "no fallback") {
		t.Fatalf("invalid OpenSSL configuration did not refuse HTTPS locally: %+v", run)
	}
	if _, err := httpscheck.OpenSSLRuntimeDiagnostics(); err == nil || !strings.Contains(err.Error(), "no fallback") {
		t.Fatalf("invalid OpenSSL configuration did not refuse diagnostics: %v", err)
	}
}
