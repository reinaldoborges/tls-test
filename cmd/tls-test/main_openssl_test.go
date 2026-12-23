//go:build linux && cgo && openssl

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestOpenSSLDiagnosticsReportsRuntimeWithoutStartingTheTUI(t *testing.T) {
	expected, err := httpscheck.OpenSSLRuntimeDiagnostics()
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"tls-test", "--openssl-diagnostics"}, &stdout, &stderr); code != 0 {
		t.Fatalf("diagnostics exit code = %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), expected) || stderr.Len() != 0 {
		t.Fatalf("unexpected diagnostics output: stdout=%s stderr=%s", stdout.String(), stderr.String())
	}
}
