package main

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func imageCheckCommand(t *testing.T, arg string, env ...string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestImageCheckCommandChild$")
	cmd.Env = append(os.Environ(), "TLS_TEST_IMAGE_CHECK_CHILD="+arg)
	cmd.Env = append(cmd.Env, env...)
	return cmd.CombinedOutput()
}

func TestImageCheckCertificate(t *testing.T) {
	output, err := imageCheckCommand(t, "--image-check-ca")
	if err != nil {
		t.Fatalf("image check CA: %v: %s", err, output)
	}
	block, rest := pem.Decode(output)
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		t.Fatalf("expected one PEM certificate: %s", output)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA {
		t.Fatalf("fixture certificate is not a CA: %v", err)
	}
}

func TestImageCheckCommandChild(t *testing.T) {
	arg := os.Getenv("TLS_TEST_IMAGE_CHECK_CHILD")
	if arg == "" {
		return
	}
	os.Args = []string{"tls-test", arg}
	main()
	os.Exit(0)
}
