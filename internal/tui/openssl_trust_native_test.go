//go:build linux && cgo && openssl

package tui

import (
	"bytes"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestOpenSSLLoadedTrustStartsOnlyOnRequest(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	for _, operation := range []testconfig.Operation{testconfig.HTTPSOperation, testconfig.DiscoveryOperation} {
		for _, policy := range []testconfig.TrustPolicy{testconfig.TrustSystemAndCustom, testconfig.TrustCustomOnly, testconfig.TrustUnverified} {
			t.Run(string(operation)+"/"+string(policy), func(t *testing.T) {
				config := testconfig.Config{FormatVersion: testconfig.CurrentFormatVersion, Operation: operation,
					Backend: httpscheck.BackendOpenSSL, URL: server.URL, TrustPolicy: policy,
					TLS: testconfig.TLSSettings{VersionMode: "default"}}
				if policy != testconfig.TrustUnverified {
					config.AdditionalCAPEM = ca
				}
				path := filepath.Join(t.TempDir(), "config.json")
				if err := testconfig.Save(path, config, false); err != nil {
					t.Fatal(err)
				}
				service := &controlPaneDiscoveryService{}
				model := NewControlPaneModel(service)
				for model.focus != controlPaneLoadFocus {
					model, _ = pressControlPaneKey(t, model, tea.KeyTab)
				}
				model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
				model, _ = pasteControlPaneText(t, model, path)
				model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
				if model.running || service.calls != 0 || service.discoveryCalls != 0 {
					t.Fatal("loading started a test")
				}
				model = focusControlPaneStart(t, model)
				model, command := pressControlPaneKey(t, model, tea.KeyEnter)
				if command == nil {
					t.Fatalf("start rejected trust: %s", model.validation)
				}
				model, _ = applyControlPaneCommand(t, model, command)
				got := service.config
				if operation == testconfig.DiscoveryOperation {
					got = service.discoveryConfig.Config
				}
				if got.Backend != httpscheck.BackendOpenSSL || got.SkipVerification != (policy == testconfig.TrustUnverified) ||
					got.TrustOnlyCustomRoots != (policy == testconfig.TrustCustomOnly) ||
					!bytes.Equal(got.AdditionalCAPEM, config.AdditionalCAPEM) {
					t.Fatalf("trust not applied: %+v", got)
				}
			})
		}
	}
}
