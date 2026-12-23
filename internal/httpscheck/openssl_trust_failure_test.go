//go:build linux && cgo && openssl

package httpscheck

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenSSLVerificationFailuresRetainPeer(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		expired      bool
		wrongName    bool
	}{
		{name: "expired", reason: "expired", expired: true},
		{name: "wrong DNS name", reason: "hostname mismatch", wrongName: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, ca := controlledCAServerWithExpiredLeaf(t, tc.expired)
			defer server.Close()
			target := server.URL
			if tc.wrongName {
				target = strings.Replace(target, "127.0.0.1", "localhost", 1)
			}

			config := Config{Backend: BackendOpenSSL, URL: target, AdditionalCAPEM: ca, TrustOnlyCustomRoots: true}
			https := NewService().Run(context.Background(), config)
			if https.Failure == nil || https.Failure.Stage != StageVerification ||
				https.Verification.Status != StatusFailed || !strings.Contains(https.Verification.Reason, tc.reason) ||
				len(https.TLS.PeerCertificates) == 0 || len(https.TLS.VerifiedChains) != 0 ||
				https.HTTP.Status != StatusNotAttempted {
				t.Fatalf("HTTPS: %+v", https)
			}
			discovery := NewService().Discover(context.Background(), DiscoveryConfig{Config: config, DefaultVersions: true})
			if discovery.Stopped != "" || len(discovery.Observations) != 1 {
				t.Fatalf("discovery: %+v", discovery)
			}
			observation := discovery.Observations[0]
			if observation.FailureStage != StageVerification || observation.Verification.Status != StatusFailed ||
				!strings.Contains(observation.Verification.Reason, tc.reason) ||
				len(observation.Actual.PeerCertificates) == 0 || len(observation.Actual.VerifiedChains) != 0 {
				t.Fatalf("discovery: %+v", observation)
			}
		})
	}
}
func TestOpenSSLSystemAndCustomTrustRemainDistinct(t *testing.T) {
	if os.Getenv("TLS_TEST_OPENSSL_TRUST_CHILD") == "1" {
		custom, err := os.ReadFile(os.Getenv("TLS_TEST_OPENSSL_CUSTOM_CA"))
		if err != nil {
			t.Fatal(err)
		}
		system, err := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
		if err != nil {
			t.Fatal(err)
		}
		both := append(append([]byte(nil), custom...), system...)
		for _, tc := range []struct {
			name, target string
			custom       []byte
			customOnly   bool
			success      bool
		}{
			{"system", os.Getenv("TLS_TEST_OPENSSL_SYSTEM_URL"), nil, false, true},
			{"system plus custom trusts system", os.Getenv("TLS_TEST_OPENSSL_SYSTEM_URL"), custom, false, true},
			{"system plus custom trusts custom", os.Getenv("TLS_TEST_OPENSSL_CUSTOM_URL"), custom, false, true},
			{"custom only excludes system", os.Getenv("TLS_TEST_OPENSSL_SYSTEM_URL"), custom, true, false},
			{"custom bundle trusts system", os.Getenv("TLS_TEST_OPENSSL_SYSTEM_URL"), both, true, true},
			{"custom bundle trusts custom", os.Getenv("TLS_TEST_OPENSSL_CUSTOM_URL"), both, true, true},
			{"system remains unchanged", os.Getenv("TLS_TEST_OPENSSL_CUSTOM_URL"), nil, false, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				config := Config{Backend: BackendOpenSSL, URL: tc.target, AdditionalCAPEM: tc.custom, TrustOnlyCustomRoots: tc.customOnly}
				result := NewService().Run(context.Background(), config)
				expected := StatusFailed
				if tc.success {
					expected = StatusSucceeded
				}
				if result.Verification.Status != expected || (!tc.success && (result.Failure == nil || result.Failure.Stage != StageVerification)) {
					t.Fatalf("HTTPS: verification=%+v failure=%+v", result.Verification, result.Failure)
				}
				discovery := NewService().Discover(context.Background(), DiscoveryConfig{Config: config, DefaultVersions: true})
				if len(discovery.Observations) != 1 || discovery.Observations[0].Verification.Status != expected ||
					(!tc.success && discovery.Observations[0].FailureStage != StageVerification) {
					t.Fatalf("discovery: %+v", discovery)
				}
			})
		}
		return
	}
	systemServer, systemCA := controlledCAServer(t)
	defer systemServer.Close()
	customServer, customCA := controlledCAServer(t)
	defer customServer.Close()
	dir := t.TempDir()
	systemFile, customFile := filepath.Join(dir, "system.pem"), filepath.Join(dir, "custom.pem")
	if err := os.WriteFile(systemFile, systemCA, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customFile, customCA, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenSSLSystemAndCustomTrustRemainDistinct$")
	cmd.Env = append(os.Environ(), "TLS_TEST_OPENSSL_TRUST_CHILD=1", "TLS_TEST_OPENSSL_CUSTOM_CA="+customFile,
		"TLS_TEST_OPENSSL_SYSTEM_URL="+systemServer.URL, "TLS_TEST_OPENSSL_CUSTOM_URL="+customServer.URL,
		"SSL_CERT_FILE="+systemFile, "SSL_CERT_DIR="+dir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated trust: %v\n%s", err, output)
	}
}
