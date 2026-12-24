//go:build linux && cgo && openssl

package tui

import (
	"path/filepath"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestOpenSSLLoadedDefaultModesRetainExplicitSelections(t *testing.T) {
	for _, operation := range []testconfig.Operation{testconfig.HTTPSOperation, testconfig.DiscoveryOperation} {
		t.Run(string(operation), func(t *testing.T) {
			config := testconfig.Config{
				FormatVersion: testconfig.CurrentFormatVersion, Operation: operation,
				Backend: httpscheck.BackendOpenSSL, URL: "https://example.test/", TrustPolicy: testconfig.TrustSystem,
				TLS: testconfig.TLSSettings{
					VersionMode: "default", Versions: "1.2", VersionInitialized: true,
					CipherMode: "default", CipherSuites: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", CipherInitialized: true,
					TLS13CipherSuiteMode: "default", TLS13CipherSuites: "TLS_AES_128_GCM_SHA256", TLS13CipherSuiteInitialized: true,
					GroupMode: "default", Groups: "default", GroupSelections: "X25519",
					SignatureMode: "default", SignatureSchemes: "ed25519", SignatureInitialized: true,
					AllowLegacy: "yes",
				},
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
			if service.calls != 0 || service.discoveryCalls != 0 {
				t.Fatal("loading started networking")
			}
			model = focusControlPaneStart(t, model)
			model, command := pressControlPaneKey(t, model, tea.KeyEnter)
			if command == nil {
				t.Fatalf("retained default-mode selections blocked Start: %s", model.validation)
			}
			model, _ = applyControlPaneCommand(t, model, command)
			got := service.config
			if operation == testconfig.DiscoveryOperation {
				got = service.discoveryConfig.Config
			}
			if got.TLS.Versions != nil || got.TLS.CipherSuites != nil || got.TLS.TLS13CipherSuites != nil ||
				got.TLS.Groups != nil || got.TLS.SignatureSchemes != nil {
				t.Fatalf("retained selections changed the default offer: %+v", got.TLS)
			}
			saved, err := model.configurationForSave()
			if err != nil || saved.TLS.CipherSuites != config.TLS.CipherSuites ||
				saved.TLS.TLS13CipherSuites != config.TLS.TLS13CipherSuites ||
				saved.TLS.GroupSelections != config.TLS.GroupSelections ||
				saved.TLS.SignatureSchemes != config.TLS.SignatureSchemes || saved.TLS.Versions != config.TLS.Versions {
				t.Fatalf("saved selections changed: %+v, %v", saved.TLS, err)
			}
		})
	}
}

func TestOpenSSLLoadedUnsupportedOffersAreFlaggedDrafts(t *testing.T) {
	tests := map[string]func(*testconfig.TLSSettings){
		"versions": func(s *testconfig.TLSSettings) {
			s.VersionMode, s.Versions, s.VersionInitialized = "explicit", "1.2,1.3", true
		},
		"older suites": func(s *testconfig.TLSSettings) {
			s.CipherMode, s.CipherSuites, s.CipherInitialized = "explicit", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", true
		},
		"TLS 1.3 suites": func(s *testconfig.TLSSettings) {
			s.TLS13CipherSuiteMode, s.TLS13CipherSuites, s.TLS13CipherSuiteInitialized = "explicit", "TLS_AES_128_GCM_SHA256", true
		},
		"groups": func(s *testconfig.TLSSettings) {
			s.GroupMode, s.Groups, s.GroupSelections = "explicit", "X25519", "X25519"
		},
		"signatures": func(s *testconfig.TLSSettings) {
			s.SignatureMode, s.SignatureSchemes, s.SignatureInitialized = "explicit", "ed25519", true
		},
	}
	for name, modify := range tests {
		t.Run(name, func(t *testing.T) {
			config := testconfig.Config{
				FormatVersion: testconfig.CurrentFormatVersion, Operation: testconfig.HTTPSOperation,
				Backend: httpscheck.BackendOpenSSL, URL: "https://example.test/", TrustPolicy: testconfig.TrustSystem,
				TLS: testconfig.TLSSettings{VersionMode: "default", TLS13CipherSuiteMode: "default", SignatureMode: "default"},
			}
			modify(&config.TLS)
			path := filepath.Join(t.TempDir(), "draft.json")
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
			saved, err := model.configurationForSave()
			if err != nil || saved.TLS != config.TLS {
				t.Fatalf("draft did not survive load and save: %+v, %v", saved.TLS, err)
			}
			model = focusControlPaneStart(t, model)
			model, command := pressControlPaneKey(t, model, tea.KeyEnter)
			if command != nil || service.calls != 0 || service.discoveryCalls != 0 || model.validation == "" {
				t.Fatalf("unsupported draft reached networking: %s", model.validation)
			}
		})
	}
}
