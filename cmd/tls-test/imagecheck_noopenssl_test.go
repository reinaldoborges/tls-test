//go:build !linux || !cgo || !openssl

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestImageCheckFailsWithoutOpenSSL(t *testing.T) {
	cert, err := imageCheckCommand(t, "--image-check-ca")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "root.pem")
	if err := os.WriteFile(path, cert, 0600); err != nil {
		t.Fatal(err)
	}
	output, err := imageCheckCommand(t, "--image-check",
		"SSL_CERT_FILE="+path, "SSL_CERT_DIR="+dir)
	if err == nil {
		t.Fatalf("image check accepted missing OpenSSL: %s", output)
	}
	for _, want := range []string{"runtime=" + runtime.GOOS + "/" + runtime.GOARCH, "Go HTTPS verified", "Go custom-only trust isolated", "OpenSSL", "no fallback"} {
		if !strings.Contains(string(output), want) {
			t.Errorf("image check output missing %q: %s", want, output)
		}
	}
}
