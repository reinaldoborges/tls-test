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

func TestOpenSSLUnverifiableConfigurationsFailBeforeNetworking(t *testing.T) {
	tests := map[string]string{
		"malformed":           "openssl_conf = init\n[init\n",
		"invalid diagnostics": "config_diagnostics = nonsense\n",
		"unknown module":      "openssl_conf = init\n[init]\nalg_section = props\n[props]\ndefault_properties = fips=yes\n",
		"environment values":  "openssl_conf = $ENV::TLS_TEST_POLICY_SECTION\n",
		"unsupported policy":  "openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = policy\n[policy]\nCipherString = DEFAULT\n",
	}
	for name, config := range tests {
		t.Run(name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			path := filepath.Join(t.TempDir(), "openssl.cnf")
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
				t.Fatal("unverifiable OpenSSL configuration reached the peer")
			}
		})
	}
}
