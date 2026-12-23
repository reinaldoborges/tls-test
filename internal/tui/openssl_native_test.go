//go:build linux && cgo && openssl

package tui

import (
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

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
