package testconfig_test

import (
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestInactiveOlderCipherSelectionSurvivesPersistence(t *testing.T) {
	config := testconfig.Config{
		FormatVersion: testconfig.CurrentFormatVersion, Operation: testconfig.HTTPSOperation,
		Backend: httpscheck.BackendGo, URL: "https://example.test/", TrustPolicy: testconfig.TrustSystem,
		TLS: testconfig.TLSSettings{VersionMode: "explicit", Versions: "1.3", CipherMode: "explicit",
			CipherSuites: "TLS_FUTURE_SUITE", CipherInitialized: true},
	}
	data, err := testconfig.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := testconfig.Unmarshal(data)
	if err != nil || restored.TLS.CipherSuites != "TLS_FUTURE_SUITE" || restored.TLS.CipherMode != "explicit" {
		t.Fatalf("inactive selection not retained: %+v, %v", restored.TLS, err)
	}
	restored.TLS.Versions = "1.2"
	if err := restored.Validate(); err == nil {
		t.Fatal("activating an unknown cipher suite must fail")
	}
}

func TestExplicitVersionSelectionRoundTripsForBothBackendsAndOperations(t *testing.T) {
	for _, backend := range []httpscheck.Backend{httpscheck.BackendGo, httpscheck.BackendOpenSSL} {
		for _, operation := range []testconfig.Operation{testconfig.HTTPSOperation, testconfig.DiscoveryOperation} {
			config := testconfig.Config{
				FormatVersion: testconfig.CurrentFormatVersion, Operation: operation, Backend: backend,
				URL: "https://example.test/", TrustPolicy: testconfig.TrustSystem,
				TLS: testconfig.TLSSettings{VersionMode: "explicit", Versions: "1.0,1.3", VersionInitialized: true, AllowLegacy: "yes"},
			}
			data, err := testconfig.Marshal(config)
			if err != nil {
				t.Fatalf("%s/%s marshal: %v", backend, operation, err)
			}
			loaded, err := testconfig.Unmarshal(data)
			if err != nil || loaded.Backend != backend || loaded.Operation != operation || loaded.TLS != config.TLS {
				t.Fatalf("%s/%s round trip = %+v, %v", backend, operation, loaded, err)
			}
		}
	}
}

func TestExplicitVersionModeRejectsMalformedSelections(t *testing.T) {
	for _, selection := range []string{"", "1.2,1.2", "1.4"} {
		config := testconfig.Config{
			FormatVersion: testconfig.CurrentFormatVersion, Operation: testconfig.HTTPSOperation,
			URL: "https://example.test/", TrustPolicy: testconfig.TrustSystem,
			TLS: testconfig.TLSSettings{VersionMode: "explicit", Versions: selection},
		}

		if _, err := testconfig.Marshal(config); err == nil || !strings.Contains(err.Error(), "version") {
			t.Fatalf("selection %q should be rejected: %v", selection, err)
		}
	}
}

func TestCipherSelectionUsesSharedLegacyOptIn(t *testing.T) {
	for _, operation := range []testconfig.Operation{testconfig.HTTPSOperation, testconfig.DiscoveryOperation} {
		config := testconfig.Config{
			FormatVersion: testconfig.CurrentFormatVersion, Operation: operation,
			URL: "https://example.test/", TrustPolicy: testconfig.TrustSystem,
			TLS: testconfig.TLSSettings{VersionMode: "explicit", Versions: "1.2",
				CipherMode: "explicit", CipherInitialized: true, CipherSuites: "TLS_RSA_WITH_RC4_128_SHA",
				AllowInsecure: "yes"},
		}
		if err := config.Validate(); err == nil {
			t.Fatal("insecure cipher must require shared legacy opt-in")
		}
		config.TLS.CipherMode = ""
		if err := config.Validate(); err == nil {
			t.Fatal("legacy-format insecure cipher must require shared legacy opt-in")
		}
		config.TLS.CipherMode = "explicit"
		config.TLS.AllowLegacy = "yes"
		data, err := testconfig.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := testconfig.Unmarshal(data)
		if err != nil || loaded.TLS != config.TLS {
			t.Fatalf("cipher configuration not preserved: %+v, %v", loaded.TLS, err)
		}
		config.TLS.CipherSuites += ",TLS_RSA_WITH_RC4_128_SHA"
		if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("duplicate suite accepted: %v", err)
		}
	}
}
