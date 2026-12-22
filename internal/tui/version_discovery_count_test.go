package tui

import (
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestDiscoveryWarnsWhenRequestedCombinationsExceedLimit(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.configOperation = testconfig.DiscoveryOperation
	model.versionMode, model.versionSelections = "explicit", "1.0,1.1,1.2,1.3"
	model.tlsInputs[3].SetValue("yes")
	model.tlsInputs[5].SetValue(strings.Join(controlPaneGroupNames, ","))
	model.tlsInputs[2].SetValue("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")
	view := model.configurationContent()
	if !strings.Contains(view, "72") || !strings.Contains(view, "32") || !strings.Contains(view, "unattempted") {
		t.Fatalf("discovery limit warning missing: %s", view)
	}
}

func TestDiscoveryCombinationCountKeepsSuiteCategoriesIndependent(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.configOperation = testconfig.DiscoveryOperation
	model.versionMode, model.versionSelections = "explicit", "1.2,1.3"
	model.tlsInputs[2].SetValue("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")
	model.tls13CipherSuiteMode = "explicit"
	model.tls13CipherSuites = "TLS_AES_128_GCM_SHA256,TLS_CHACHA20_POLY1305_SHA256"

	count, ok := model.discoveryCombinationCount()
	if !ok || count != 8 {
		t.Fatalf("requested combinations = %d, known = %t; want applicable and inapplicable offers for each suite category", count, ok)
	}

}

func TestDiscoveryCombinationCountIncludesInactiveSignatures(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.configOperation = testconfig.DiscoveryOperation
	model.versionMode, model.versionSelections = "explicit", "1.1"
	model.signatureMode, model.signatureSelections = "explicit", "ed25519,rsa_pss_rsae_sha256"
	count, ok := model.discoveryCombinationCount()
	if !ok || count != 3 {
		t.Fatalf("requested combinations = %d, known = %t; want one offer and two inapplicable signatures", count, ok)
	}
}
