//go:build linux && cgo && openssl

package httpscheck_test

import (
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestOpenSSLDiscoveryTLS12(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("discovery sent an HTTP request")
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "root.pem")
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(path, root, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenSSLTrustedDiscoveryChild$")
	cmd.Env = append(os.Environ(), "TLS_TEST_OPENSSL_URL="+server.URL, "TLS_TEST_OPENSSL_VERSION=TLS 1.2",
		"SSL_CERT_FILE="+path, "SSL_CERT_DIR="+dir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("TLS 1.2 child: %v\n%s", err, output)
	}
}
