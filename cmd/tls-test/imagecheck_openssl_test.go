//go:build linux && cgo && openssl

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImageCheckOpenSSL(t *testing.T) {
	cert, err := imageCheckCommand(t, "--image-check-ca")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "root.pem")
	if err := os.WriteFile(path, cert, 0600); err != nil {
		t.Fatal(err)
	}
	output, err := imageCheckCommand(t, "--image-check", "SSL_CERT_FILE="+path, "SSL_CERT_DIR="+dir)
	if err != nil {
		t.Fatalf("image check: %v: %s", err, output)
	}
	for _, want := range []string{
		"Go HTTPS verified", "Go custom-only trust isolated", "OpenSSL HTTPS verified",
		"OpenSSL offered versions=", "OpenSSL discovery verified",
		"OpenSSL custom trust rejected without fallback",
	} {
		if !strings.Contains(string(output), want) {
			t.Errorf("image check output missing %q: %s", want, output)
		}
	}
}
