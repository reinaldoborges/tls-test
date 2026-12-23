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

func TestOpenSSLSoftLoadedMissingProviderFailsBeforeNetworking(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "openssl.cnf")
	config := "openssl_conf = init\n[init]\nproviders = providers\n" +
		"[providers]\ndefault = default_provider\nmissing = missing_provider\n" +
		"[default_provider]\nactivate = 1\n[missing_provider]\nactivate = 1\nsoft_load = 1\nmodule = " + filepath.Join(dir, "missing.so") + "\n"
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenSSLInvalidProviderChild$")
	cmd.Env = append(os.Environ(), "OPENSSL_CONF="+path, "TLS_TEST_OPENSSL_POLICY_URL=https://"+listener.Addr().String())
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("configuration child: %v\n%s", err, output)
	}
	_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond))
	conn, err := listener.Accept()
	if err == nil {
		conn.Close()
		t.Fatal("unverifiable OpenSSL provider reached the peer")
	}
}
