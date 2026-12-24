//go:build !linux || !cgo || !openssl

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestOpenSSLDiagnosticsDoesNotStartTheTUIWhenUnavailable(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"tls-test", "--openssl-diagnostics"}, &stdout, &stderr); code == 0 {
		t.Fatal("diagnostics succeeded in a Go-only build")
	}
	if stdout.Len() != 0 {
		t.Fatalf("diagnostics wrote unexpected stdout: %s", stdout.String())
	}
	if got := stderr.String(); !strings.Contains(got, "not included") || !strings.Contains(got, "docs/usage.md") || !strings.Contains(got, "no fallback") {
		t.Fatalf("diagnostics did not explain unavailable OpenSSL runtime: %s", got)
	}
	if strings.Contains(stderr.String(), "terminal application failed") {
		t.Fatalf("diagnostics started the TUI: %s", stderr.String())
	}
}
