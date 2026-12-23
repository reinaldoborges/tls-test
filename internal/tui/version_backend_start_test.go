package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestUnavailableBackendIsRejectedAtStartInDefaultMode(t *testing.T) {
	for _, operation := range []testconfig.Operation{testconfig.HTTPSOperation, testconfig.DiscoveryOperation} {
		if operation == testconfig.DiscoveryOperation && httpscheck.ValidateBackend(httpscheck.BackendOpenSSL) == nil {
			continue
		}
		service := &controlPaneDiscoveryService{}
		model := NewControlPaneModel(service)
		model.input.SetValue("https://example.test/")
		model.backend, model.configOperation = httpscheck.BackendOpenSSL, operation
		model = focusControlPaneStart(t, model)
		model, command := pressControlPaneKey(t, model, tea.KeyEnter)
		if command != nil || service.calls != 0 || service.discoveryCalls != 0 || !strings.Contains(model.validation, "OpenSSL") {
			t.Fatalf("%s start did not reject unavailable backend: %q", operation, model.validation)
		}
	}
}
