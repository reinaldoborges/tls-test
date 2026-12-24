package tui

import (
	"crypto/tls"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestCipherSelectionRequiresSharedLegacyOptIn(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.versionMode, model.versionSelections = "explicit", "1.2"
	model.cipherMode, model.cipherInitialized = "explicit", true
	model.tlsInputs[2].SetValue("TLS_RSA_WITH_RC4_128_SHA")
	model.tlsInputs[4].SetValue("yes")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || service.calls != 0 || !strings.Contains(model.validation, "opt-in") {
		t.Fatalf("insecure selection bypassed shared opt-in: %s", model.validation)
	}
	model.tlsInputs[3].SetValue("yes")
	model = focusControlPaneStart(t, model)
	model, command = pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("legacy opt-in did not enable selection: %s", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if !service.config.TLS.AllowInsecureCiphers {
		t.Fatal("shared legacy opt-in did not reach HTTPS test")
	}
}

func TestCipherSelectionStartsOnlyOnGoAndIsRetainedAcrossBackends(t *testing.T) {
	for _, operation := range []testconfig.Operation{testconfig.HTTPSOperation, testconfig.DiscoveryOperation} {
		service := &controlPaneDiscoveryService{}
		model := NewControlPaneModel(service)
		model.input.SetValue("https://example.test/")
		model.configOperation = operation
		model.versionMode, model.versionSelections = "explicit", "1.2"
		model.cipherMode, model.cipherInitialized = "explicit", true
		model.tlsInputs[2].SetValue("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
		model.backend = httpscheck.BackendOpenSSL
		model = focusControlPaneStart(t, model)
		model, command := pressControlPaneKey(t, model, tea.KeyEnter)
		if command != nil || !strings.Contains(model.validation, "OpenSSL") || service.calls != 0 || service.discoveryCalls != 0 {
			t.Fatalf("unavailable backend started or lacked guidance: %s", model.validation)
		}
		model.backend = httpscheck.BackendGo
		model = focusControlPaneStart(t, model)
		model, command = pressControlPaneKey(t, model, tea.KeyEnter)
		if command == nil {
			t.Fatalf("valid cipher selection rejected: %s", model.validation)
		}
		model, _ = applyControlPaneCommand(t, model, command)
		options := service.config.TLS
		if operation == testconfig.DiscoveryOperation {
			options = service.discoveryConfig.Config.TLS
		}
		if len(options.CipherSuites) != 1 || options.CipherSuites[0] != tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 {
			t.Fatalf("cipher selection lost across backend changes: %v", options.CipherSuites)
		}
	}
}

func TestVersionSelectorKeyboardFilteringRetainsHiddenChoices(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.setFocus(controlPaneVersionsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	assertControlPaneFitsMinimumTerminal(t, model)
	if view := model.View().Content; !strings.Contains(view, "snapshot") {
		t.Fatalf("known default snapshot not identified: %s", view)
	}

	model, _ = pressControlPaneKey(t, model, '/')
	next, _ := model.Update(tea.PasteMsg{Content: "1.3"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, ' ')
	model, _ = pressControlPaneKey(t, model, 'd')
	model, _ = pressControlPaneKey(t, model, 'e')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if service.calls != 0 {
		t.Fatal("selector started networking")
	}
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("start rejected retained selection: %s", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	got := service.config.TLS.Versions
	if len(got) != 1 || got[0] != tls.VersionTLS12 {
		t.Fatalf("hidden version was lost or filtered version remained: %v", got)
	}
}

func TestVersionSelectorPersistsDefaultAndRetainedChoicesWithoutStarting(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.setFocus(controlPaneVersionsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	model, _ = pressControlPaneKey(t, model, 'd')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	path := filepath.Join(t.TempDir(), "selection.json")
	for model.focus != controlPaneSaveFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pasteControlPaneText(t, model, path)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	saved, err := testconfig.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if saved.TLS.VersionMode != "default" || saved.TLS.Versions != "1.2,1.3" {
		t.Fatalf("saved selection: %+v", saved.TLS)
	}
	restored := NewControlPaneModel(service)
	for restored.focus != controlPaneLoadFocus {
		restored, _ = pressControlPaneKey(t, restored, tea.KeyTab)
	}
	restored, _ = pressControlPaneKey(t, restored, tea.KeyEnter)
	restored, _ = pasteControlPaneText(t, restored, path)
	restored, _ = pressControlPaneKey(t, restored, tea.KeyEnter)
	if service.calls != 0 || restored.running {
		t.Fatal("loading started networking")
	}
	restored.setFocus(controlPaneVersionsEditFocus)
	restored, _ = pressControlPaneKey(t, restored, tea.KeyEnter)
	restored, _ = pressControlPaneKey(t, restored, 'e')
	if view := restored.View().Content; !strings.Contains(view, "Selected: 2 / 4") || !strings.Contains(view, "snapshot") {
		t.Fatalf("saved explicit selection not restored: %s", view)
	}
}

func TestVersionSelectorRejectsLegacyWithoutOptIn(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.setFocus(controlPaneVersionsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	model, _ = pressControlPaneKey(t, model, ' ')
	if view := model.View().Content; !strings.Contains(view, "require explicit legacy opt-in") || !strings.Contains(view, "Selected: 2 / 4") {
		t.Fatalf("legacy choice was not gated: %s", view)
	}
}

func TestStartRejectsInexpressibleExactHTTPSVersionsBeforeService(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.versionMode, model.versionSelections, model.versionInitialized = "explicit", "1.0,1.3", true
	model.tlsInputs[3].SetValue("yes")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || service.calls != 0 || !strings.Contains(model.validation, "contiguous") {
		t.Fatalf("invalid selection started service or lacked guidance: %q", model.validation)
	}
}

func TestCipherSelectorRetainsFilteredChoicesAndDefaultMode(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.input.SetValue("https://example.test/")
	model.setFocus(controlPaneCipherEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	if view := model.View().Content; !strings.Contains(view, "Backend defaults are unknown") {
		t.Fatalf("unknown backend defaults must not be guessed: %s", view)
	}
	model, _ = pressControlPaneKey(t, model, '/')
	model, _ = pasteControlPaneText(t, model, "ECDHE_RSA_WITH_AES_128_GCM")
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, ' ')
	model, _ = pressControlPaneKey(t, model, 'd')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	saved, err := model.configurationForSave()
	if err != nil {
		t.Fatal(err)
	}
	if saved.TLS.CipherMode != "default" || saved.TLS.CipherSuites != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" {
		t.Fatalf("cipher selection not retained: %+v", saved.TLS)
	}
}

func TestTLS13CipherSuiteSelectorFiltersRetainedChoicesAndRejectsGoWhenActive(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	defaults, known := httpscheck.DefaultTLS13CipherSuites(httpscheck.BackendGo)
	if !known {
		t.Fatal("Go defaults should be known")
	}
	for model.focus != controlPaneTLS13EditFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	if !strings.Contains(model.View().Content, "Go crypto/tls cannot enforce") ||
		!strings.Contains(model.View().Content, "snapshot") {
		t.Fatalf("known Go defaults were not shown as an unsupported snapshot: %s", model.View().Content)
	}

	model, _ = pressControlPaneKey(t, model, '/')
	model, _ = pasteControlPaneText(t, model, "TLS_AES_128_GCM_SHA256")
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, ' ')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if service.calls != 0 || strings.Contains(model.tls13CipherSuites, "TLS_AES_128_GCM_SHA256") {
		t.Fatalf("filtering changed hidden selections or selector started networking: %q, calls=%d",
			model.tls13CipherSuites, service.calls)
	}
	for _, id := range defaults {
		if id == tls.TLS_AES_128_GCM_SHA256 {
			continue
		}
		if !strings.Contains(model.tls13CipherSuites, httpscheck.TLS13CipherSuiteName(id)) {
			t.Fatalf("filtering dropped hidden default %s: %q", httpscheck.TLS13CipherSuiteName(id), model.tls13CipherSuites)
		}
	}
	selected := model.tls13CipherSuites
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'd')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.tls13CipherSuiteMode != "default" || model.tls13CipherSuites != selected {
		t.Fatalf("switching to defaults discarded the exact suite list: mode=%q suites=%q",
			model.tls13CipherSuiteMode, model.tls13CipherSuites)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.tls13CipherSuiteMode != "explicit" || model.tls13CipherSuites != selected {
		t.Fatalf("switching back to explicit mode lost retained suites: mode=%q suites=%q",
			model.tls13CipherSuiteMode, model.tls13CipherSuites)
	}

	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || service.calls != 0 ||
		!strings.Contains(model.validation, "Go crypto/tls cannot enforce an explicit TLS 1.3 cipher suite selection") &&
			!strings.Contains(model.validation, "local FIPS policy") {
		t.Fatalf("active unsupported TLS 1.3 suite was not blocked at Start: %q", model.validation)
	}
}

func TestTLS13CipherSuiteSelectionIsInactiveOutsideTLS13(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.versionMode, model.versionSelections, model.versionInitialized = "explicit", "1.2", true
	model.tls13CipherSuiteMode = "explicit"
	model.tls13CipherSuites = "TLS_AES_128_GCM_SHA256"
	if got := model.tls13CipherSuiteCategoryStatus(); got != "" {
		t.Fatalf("inactive TLS 1.3 selection was flagged: %q", got)
	}
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("inactive selection prevented an HTTPS test: %q", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if len(service.config.TLS.TLS13CipherSuites) != 1 ||
		service.config.TLS.TLS13CipherSuites[0] != 0x1301 {
		t.Fatalf("inactive selection was not retained: %+v", service.config.TLS)
	}
}

func TestTLS13CipherSuiteSelectorPreservesAndAllowsRemovingOpenSSLSelections(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.tls13CipherSuiteMode = "explicit"
	model.tls13CipherSuites = "TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384"
	model.backend = httpscheck.BackendOpenSSL
	if !strings.Contains(model.tls13CipherSuiteCategoryStatus(), "OpenSSL") {
		t.Fatal("retained selection was not flagged")
	}
	for model.focus != controlPaneTLS13EditFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, '/')
	model, _ = pasteControlPaneText(t, model, "TLS_AES_128_GCM_SHA256")
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, ' ')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.tls13CipherSuiteMode != "explicit" ||
		model.tls13CipherSuites != "TLS_AES_256_GCM_SHA384" ||
		!strings.Contains(model.tls13CipherSuiteCategoryStatus(), "OpenSSL") {
		t.Fatalf("OpenSSL choice was not retained and flagged: mode=%q suites=%q status=%q",
			model.tls13CipherSuiteMode, model.tls13CipherSuites, model.tls13CipherSuiteCategoryStatus())
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'd')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.tls13CipherSuiteMode != "default" || model.tls13CipherSuites != "TLS_AES_256_GCM_SHA384" {
		t.Fatalf("default mode did not retain the remaining selection: %+v", model)
	}
}

func TestTLS13CipherSuiteSelectionReachesDiscoveryStart(t *testing.T) {
	service := &controlPaneDiscoveryService{
		discoveryResult: httpscheck.DiscoveryResult{
			Observations: []httpscheck.DiscoveryObservation{{
				Version: tls.VersionTLS13, TLS13CipherSuite: 0x1301,
				Outcome: httpscheck.DiscoveryLocalLimit,
				Detail:  "Go crypto/tls cannot enforce an explicit TLS 1.3 cipher suite selection",
			}},
		},
	}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.configOperation = testconfig.DiscoveryOperation
	model.versionMode, model.versionSelections, model.versionInitialized = "explicit", "1.2,1.3", true
	model.tls13CipherSuiteMode = "explicit"
	model.tls13CipherSuites = "TLS_AES_128_GCM_SHA256"
	model.tls13CipherSuiteInitialized = true
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil || service.discoveryCalls != 0 {
		t.Fatalf("discovery did not wait for explicit Start: %q", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if service.discoveryCalls != 1 ||
		len(service.discoveryConfig.Config.TLS.TLS13CipherSuites) != 1 ||
		service.discoveryConfig.Config.TLS.TLS13CipherSuites[0] != 0x1301 ||
		len(service.discoveryConfig.Versions) != 2 ||
		service.discoveryConfig.Versions[1] != tls.VersionTLS13 {
		t.Fatalf("discovery did not receive the exact TLS 1.3 suite selection: %+v", service.discoveryConfig)
	}
	if model.discovery == nil || len(model.discovery.Observations) != 1 ||
		model.discovery.Observations[0].Outcome != httpscheck.DiscoveryLocalLimit {
		t.Fatalf("discovery local limitation was not retained: %+v", model.discovery)
	}
}
