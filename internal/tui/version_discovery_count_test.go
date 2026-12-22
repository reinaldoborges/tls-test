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
	if !strings.Contains(view, "64") || !strings.Contains(view, "32") || !strings.Contains(view, "unattempted") {
		t.Fatalf("discovery limit warning missing: %s", view)
	}
}
