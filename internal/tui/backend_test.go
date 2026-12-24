package tui

import (
	"context"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/report"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestBackendControlAndPersistence(t *testing.T) {
	m := NewControlPaneModel(httpscheck.NewService())
	m.input.SetValue("https://example.test/")
	if !strings.Contains(normalizeFormText(m.configurationContent()), "Backend: go") {
		t.Fatal("default backend not shown")
	}

	m.setFocus(controlPaneBackendFocus)
	next, _ := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = next.(ControlPaneModel)
	if !strings.Contains(normalizeFormText(m.configurationContent()), "Backend: openssl") {
		t.Fatal("selected backend not shown")
	}

	for _, operation := range []testconfig.Operation{testconfig.HTTPSOperation, testconfig.DiscoveryOperation} {
		m.configOperation = operation
		if operation == testconfig.DiscoveryOperation {
			m.tlsInputs[7].SetValue("1.2,1.3")
		}
		config, err := m.configurationForSave()
		if err != nil {
			t.Fatal(err)
		}
		data, err := testconfig.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := testconfig.Unmarshal(data)
		if err != nil {
			t.Fatal(err)
		}
		restored := NewControlPaneModel(httpscheck.NewService())
		restored.applyInputSnapshot(snapshotFromTestConfig(loaded))
		if restored.backend != httpscheck.BackendOpenSSL || restored.configOperation != operation {
			t.Fatalf("backend or operation not restored: %+v", restored.Model)
		}
	}
}

func TestBackendIdentifiedInReports(t *testing.T) {
	config := httpscheck.Config{URL: "https://127.0.0.1:1/", Backend: httpscheck.BackendOpenSSL, CustomCARequested: true}
	service := httpscheck.NewService()
	result := service.Run(context.Background(), config)
	discoveryConfig := httpscheck.DiscoveryConfig{Config: config}
	discovery := service.Discover(context.Background(), discoveryConfig)
	m := NewControlPaneModel(service)
	m.reportURL = config.URL
	m.requestedConfig, m.reportConfig, m.result = config, config, &result
	m.reportCollapsed = map[string]bool{"Outcome": false, "TLS": false}
	if text := m.reportContent(); !strings.Contains(text, "Backend: openssl") || !strings.Contains(text, "TLS: not attempted") || !strings.Contains(text, "ALPN:") {
		t.Fatalf("HTTPS report missing backend or handshake status: %s", text)
	}

	m.discoveryConfig, m.discovery = discoveryConfig, &discovery
	if text := m.reportContent(); !strings.Contains(text, "Backend: openssl") || !strings.Contains(text, "Completed observations: 0") {
		t.Fatalf("discovery report missing backend or observations: %s", text)
	}
	for _, generate := range []func() (string, error){
		func() (string, error) { return report.HTTPS(config, result, report.Options{}) },
		func() (string, error) { return report.Discovery(discoveryConfig, discovery, report.Options{}) },
	} {
		text, err := generate()
		if err != nil || !strings.Contains(text, "Backend: openssl") {
			t.Fatalf("export missing backend: %v\n%s", err, text)
		}
	}
}

func TestSelectedOpenSSLIsRejectedAtBothStarts(t *testing.T) {
	for _, operation := range []testconfig.Operation{testconfig.HTTPSOperation, testconfig.DiscoveryOperation} {
		t.Run(string(operation), func(t *testing.T) {
			if httpscheck.ValidateBackend(httpscheck.BackendOpenSSL) == nil {
				t.Skip("native OpenSSL default operations are available")
			}
			m := NewControlPaneModel(httpscheck.NewService())
			m.input.SetValue("https://127.0.0.1:1/")
			m.backend = httpscheck.BackendOpenSSL
			m.configOperation = operation
			m.tlsInputs[7].SetValue("1.2")
			m = focusControlPaneStart(t, m)
			m, command := pressControlPaneKey(t, m, tea.KeyEnter)
			if command != nil || !strings.Contains(m.validation, "OpenSSL") {
				t.Fatalf("backend failure not reported before Start: %s", m.validation)
			}
		})
	}
}
