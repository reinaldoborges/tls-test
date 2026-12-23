//go:build linux && cgo && openssl

package httpscheck_test

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenSSLUnavailableConfiguredLegacyProviderFailsBeforeNetworking(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "openssl.cnf")
	config := "openssl_conf = init\n[init]\nproviders = providers\n" +
		"[providers]\ndefault = default_provider\nlegacy = legacy_provider\n" +
		"[default_provider]\nactivate = 1\n[legacy_provider]\nactivate = 1\n"
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenSSLInvalidProviderChild$")
	cmd.Env = append(os.Environ(), "OPENSSL_CONF="+path, "OPENSSL_MODULES="+dir,
		"TLS_TEST_OPENSSL_POLICY_URL=https://"+listener.Addr().String())
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("configuration child: %v\n%s", err, output)
	}
	_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond))
	conn, err := listener.Accept()
	if err == nil {
		conn.Close()
		t.Fatal("unavailable OpenSSL legacy provider reached the peer")
	}
}
