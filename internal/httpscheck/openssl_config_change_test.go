//go:build linux && cgo && openssl

package httpscheck_test

import (
	"context"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestOpenSSLChangedPolicyFailsBeforeNetworking(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	path := filepath.Join(t.TempDir(), "openssl.cnf")
	if err := os.WriteFile(path, []byte("# initial configuration\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenSSLChangedPolicyChild$")
	cmd.Env = append(os.Environ(), "OPENSSL_CONF="+path, "TLS_TEST_OPENSSL_POLICY_URL=https://"+listener.Addr().String())
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("configuration child: %v\n%s", err, output)
	}
	_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond))
	conn, err := listener.Accept()
	if err == nil {
		conn.Close()
		t.Fatal("changed OpenSSL policy reached the peer")
	}
}

func TestOpenSSLChangedPolicyChild(t *testing.T) {
	url := os.Getenv("TLS_TEST_OPENSSL_POLICY_URL")
	if url == "" {
		t.Skip("controlled configuration supplied by parent")
	}
	if err := httpscheck.ValidateBackend(httpscheck.BackendOpenSSL); err != nil {
		t.Fatal(err)
	}
	oldModules, modulesSet := os.LookupEnv("OPENSSL_MODULES")
	if err := os.Setenv("OPENSSL_MODULES", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	changedModules := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: url}, DefaultVersions: true,
	})
	if changedModules.Attempted != 0 || !strings.Contains(changedModules.Stopped, "configuration changed") {
		t.Fatalf("changed provider path did not fail locally: %+v", changedModules)
	}
	if modulesSet {
		if err := os.Setenv("OPENSSL_MODULES", oldModules); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Unsetenv("OPENSSL_MODULES"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("OPENSSL_CONF"), []byte("# changed configuration\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: url}, DefaultVersions: true,
	})
	if result.Attempted != 0 || !strings.Contains(result.Stopped, "configuration changed") ||
		!strings.Contains(result.Stopped, "no fallback") {
		t.Fatalf("changed configuration did not fail locally: %+v", result)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	goResult := httpscheck.NewService().Run(context.Background(), httpscheck.Config{
		Backend: httpscheck.BackendGo, URL: server.URL, AdditionalCAPEM: root,
	})
	if goResult.Failure != nil || goResult.TLS.Status != httpscheck.StatusSucceeded {
		t.Fatalf("explicit Go backend failed after OpenSSL refusal: %+v", goResult)
	}
}
