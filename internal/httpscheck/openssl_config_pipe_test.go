//go:build linux && cgo && openssl

package httpscheck_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestOpenSSLNamedPipeConfigFailsWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config-pipe")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOpenSSLInvalidProviderChild$")
	cmd.Env = append(os.Environ(), "OPENSSL_CONF="+path, "TLS_TEST_OPENSSL_POLICY_URL=https://127.0.0.1:1")
	if output, err := cmd.CombinedOutput(); err != nil || ctx.Err() != nil {
		t.Fatalf("configuration refusal: %v, %v: %s", err, ctx.Err(), output)
	}
}
