package tui

import (
	"path/filepath"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestLoadedExplicitVersionsRequireStartForEachOperation(t *testing.T) {
	for _, op := range []testconfig.Operation{testconfig.HTTPSOperation, testconfig.DiscoveryOperation} {
		t.Run(string(op), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			config := testconfig.Config{
				FormatVersion: testconfig.CurrentFormatVersion, Operation: op,
				URL: "https://example.test/", TrustPolicy: testconfig.TrustSystem,
				TLS: testconfig.TLSSettings{VersionMode: "explicit", Versions: "1.2", VersionInitialized: true},
			}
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
			if service.calls != 0 || service.discoveryCalls != 0 || model.running ||
				model.versionMode != "explicit" || model.versionSelections != "1.2" {
				t.Fatalf("load started a test or lost selections: %+v", model.Model)
			}
			model = focusControlPaneStart(t, model)
			model, command := pressControlPaneKey(t, model, tea.KeyEnter)
			if command == nil || service.calls != 0 || service.discoveryCalls != 0 {
				t.Fatalf("incorrect Start behavior: %s", model.validation)
			}
			model, _ = applyControlPaneCommand(t, model, command)
			versions := service.config.Offer.Versions
			if op == testconfig.DiscoveryOperation {
				versions = service.discoveryConfig.Offers[0].Versions
				if service.discoveryCalls != 1 {
					t.Fatalf("discovery calls = %d", service.discoveryCalls)
				}
			} else if service.calls != 1 {
				t.Fatalf("HTTPS calls = %d", service.calls)
			}
			if len(versions) != 1 || versions[0] != operation.TLS12 {
				t.Fatalf("loaded exact versions not offered: %v", versions)
			}
		})
	}
}
