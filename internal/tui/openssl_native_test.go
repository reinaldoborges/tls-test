//go:build linux && cgo && openssl

package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestOpenSSLConfigurationDescribesHTTPProtocols(t *testing.T) {
	controlPane := NewControlPaneModel(&controlPaneTestService{})
	controlPane.width, controlPane.height = 200, 60
	controlPane.backend = httpscheck.BackendOpenSSL

	legacy := NewModel(&testService{})
	legacy.width, legacy.height = 200, 60
	legacy.backend = httpscheck.BackendOpenSSL

	for name, view := range map[string]string{
		"control pane": controlPane.View().Content,
		"legacy":       legacy.View().Content,
	} {
		t.Run(name, func(t *testing.T) {
			for _, text := range []string{"default offers", "HTTP/1.1", "HTTP/2"} {
				if !strings.Contains(view, text) {
					t.Errorf("configuration omitted %q: %s", text, view)
				}
			}
			if strings.Contains(view, "HTTP/1.1 only") {
				t.Errorf("configuration incorrectly excludes HTTP/2: %s", view)
			}
		})
	}
}

func TestOpenSSLStartsDefaultOperations(t *testing.T) {
	service := &controlPaneDiscoveryService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.backend = httpscheck.BackendOpenSSL
	model.configOperation = testconfig.DiscoveryOperation
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("default OpenSSL discovery did not start: %s", model.validation)
	}

	model, _ = applyControlPaneCommand(t, model, command)
	if service.discoveryCalls != 1 || !service.discoveryConfig.DefaultVersions ||
		service.discoveryConfig.Config.Backend != httpscheck.BackendOpenSSL {
		t.Fatalf("default OpenSSL discovery not selected: %+v", service.discoveryConfig)
	}

	model = NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.backend, model.configOperation = httpscheck.BackendOpenSSL, testconfig.HTTPSOperation
	model = focusControlPaneStart(t, model)
	model, command = pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("default OpenSSL HTTPS did not start: %s", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if service.calls != 1 || service.config.Backend != httpscheck.BackendOpenSSL {
		t.Fatalf("default OpenSSL HTTPS not selected: %+v", service.config)
	}
}

func TestOpenSSLDefaultOffersAllowLegacyOptIn(t *testing.T) {
	for _, operation := range []testconfig.Operation{testconfig.HTTPSOperation, testconfig.DiscoveryOperation} {
		t.Run(string(operation), func(t *testing.T) {
			service := &controlPaneDiscoveryService{}
			model := NewControlPaneModel(service)
			model.input.SetValue("https://example.test/")
			model.backend, model.configOperation = httpscheck.BackendOpenSSL, operation
			model.tlsInputs[3].SetValue("yes")
			model = focusControlPaneStart(t, model)
			model, command := pressControlPaneKey(t, model, tea.KeyEnter)
			if command == nil {
				t.Fatalf("legacy opt-in blocked default offer: %s", model.validation)
			}
			model, _ = applyControlPaneCommand(t, model, command)
			if service.calls+service.discoveryCalls != 1 {
				t.Fatalf("default offer did not start: %+v", service)
			}
		})
	}
}
