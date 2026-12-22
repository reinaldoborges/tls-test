package testconfig_test

import (
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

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
