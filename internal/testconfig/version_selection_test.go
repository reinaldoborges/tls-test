package testconfig_test

import (
	"testing"

	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestVersionSelectionRoundTripRetainsInactiveExplicitChoices(t *testing.T) {
	config := testconfig.Config{
		FormatVersion: testconfig.CurrentFormatVersion,
		Operation:     testconfig.HTTPSOperation, URL: "https://example.test/",
		TrustPolicy: testconfig.TrustSystem,
		TLS:         testconfig.TLSSettings{VersionMode: "default", Versions: "1.0,1.3"},
	}
	data, err := testconfig.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := testconfig.Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.TLS.VersionMode != "default" || loaded.TLS.Versions != "1.0,1.3" {
		t.Fatalf("version selection lost on round trip: %+v", loaded.TLS)
	}
}
