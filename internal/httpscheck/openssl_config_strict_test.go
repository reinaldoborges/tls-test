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
	"testing"
	"time"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestOpenSSLMissingConfigFailsBeforeNetworking(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenSSLInvalidProviderChild$")
	cmd.Env = append(os.Environ(),
		"OPENSSL_CONF="+filepath.Join(t.TempDir(), "missing.cnf"),
		"TLS_TEST_OPENSSL_POLICY_URL=https://"+listener.Addr().String())
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("configuration child: %v\n%s", err, output)
	}
	_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond))
	conn, err := listener.Accept()
	if err == nil {
		conn.Close()
		t.Fatal("missing OpenSSL configuration reached the peer")
	}
}

func TestGoBackendWorksWithMissingOpenSSLConfig(t *testing.T) {
	t.Setenv("OPENSSL_CONF", filepath.Join(t.TempDir(), "missing.cnf"))
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	result := httpscheck.NewService().Run(context.Background(), httpscheck.Config{
		Backend: httpscheck.BackendGo, URL: server.URL, AdditionalCAPEM: root,
	})
	if result.Failure != nil || result.TLS.Status != httpscheck.StatusSucceeded {
		t.Fatalf("explicit Go backend failed: %+v", result)
	}
}
