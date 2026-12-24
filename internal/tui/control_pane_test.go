package tui

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"charm.land/bubbles/v2/spinner"
	"github.com/charmbracelet/x/ansi"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

type controlPaneTestService struct {
	calls  int
	config httpscheck.Config
	result httpscheck.Result
}

type controlPaneDiscoveryService struct {
	controlPaneTestService
	discoveryCalls  int
	discoveryConfig httpscheck.DiscoveryConfig
	discoveryResult httpscheck.DiscoveryResult
	cancelled       bool
	started         chan struct{}
	waitForCancel   bool
	discover        func(context.Context, httpscheck.DiscoveryConfig) httpscheck.DiscoveryResult
}

func (s *controlPaneTestService) Run(_ context.Context, config httpscheck.Config) httpscheck.Result {
	s.calls++
	s.config = config
	return s.result
}

func (s *controlPaneDiscoveryService) Discover(ctx context.Context, config httpscheck.DiscoveryConfig) httpscheck.DiscoveryResult {
	s.discoveryCalls++
	s.discoveryConfig = config
	if s.discover != nil {
		return s.discover(ctx, config)
	}
	if s.waitForCancel {
		close(s.started)
		<-ctx.Done()
	}
	s.cancelled = ctx.Err() != nil
	return s.discoveryResult
}

func TestControlPaneRunsDiscoveryOnlyAfterFocusedStartAndRetainsPartialReport(t *testing.T) {
	service := &controlPaneDiscoveryService{
		started:       make(chan struct{}),
		waitForCancel: true,
		discoveryResult: httpscheck.DiscoveryResult{
			Stopped:     "context canceled",
			MaxAttempts: httpscheck.DiscoveryMaxAttempts,
			MaxDuration: httpscheck.DiscoveryMaxDuration,
			Observations: []httpscheck.DiscoveryObservation{
				{Version: tls.VersionTLS12, Outcome: httpscheck.DiscoveryAccepted},
				{Version: tls.VersionTLS13, Outcome: httpscheck.DiscoveryRejected, Detail: "fixture rejected"},
				{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256, Outcome: httpscheck.DiscoveryInconclusive},
				{Version: tls.VersionTLS13, Group: tls.X25519, Outcome: httpscheck.DiscoveryLocalLimit},
			},
		},
	}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://discovery.example/")
	model.tlsInputs[7].SetValue("1.2,1.3")

	next, command := model.Update(tea.KeyPressMsg{Code: 's', Mod: tea.ModCtrl})
	model = next.(ControlPaneModel)
	if command != nil || service.discoveryCalls != 0 || service.calls != 0 {
		t.Fatal("Ctrl+S initiated discovery in the default control pane")
	}

	model = switchControlPaneOperation(t, model)
	if model.configOperation != testconfig.DiscoveryOperation ||
		model.input.Value() != "https://discovery.example/" ||
		model.tlsInputs[7].Value() != "1.2,1.3" {
		t.Fatal("selecting discovery did not retain the shared URL and discovery versions")
	}
	model = focusControlPaneDiscoveryVersions(t, model)
	model.tlsInputs[7].SetValue("")
	next, _ = model.Update(tea.PasteMsg{Content: "1.2,1.3"})
	model = next.(ControlPaneModel)
	view := model.View().Content
	if !strings.Contains(ansi.Strip(view), "Server capability discovery") ||
		!strings.Contains(ansi.Strip(view), "Discovery versions") {
		t.Fatalf("discovery operation inputs were not shown: %s", view)
	}
	model = focusControlPaneOperation(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.configOperation != testconfig.HTTPSOperation ||
		model.input.Value() != "https://discovery.example/" ||
		model.tlsInputs[7].Value() != "1.2,1.3" {
		t.Fatal("switching back to HTTPS discarded shared or discovery-specific inputs")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.configOperation != testconfig.DiscoveryOperation ||
		model.tlsInputs[7].Value() != "1.2,1.3" {
		t.Fatal("switching back to discovery discarded its selected versions")
	}

	for model.focus != controlPaneStartFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, command = pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil || !model.running || model.area != controlPaneExecution {
		t.Fatal("focused Start did not schedule discovery")
	}
	if _, duplicate := model.Update(tea.KeyPressMsg{Code: tea.KeyEnter}); duplicate != nil {
		t.Fatal("a second operation was accepted while discovery was running")
	}
	if service.discoveryCalls != 0 || service.calls != 0 {
		t.Fatal("discovery ran before its Bubble Tea command")
	}

	batch, ok := command().(tea.BatchMsg)
	if !ok || len(batch) < 2 {
		t.Fatal("discovery start did not schedule spinner and service commands")
	}
	done := make(chan tea.Msg, 1)
	go func() { done <- batch[len(batch)-1]() }()
	select {
	case <-service.started:
	case <-time.After(5 * time.Second):
		t.Fatal("discovery service did not begin")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF2})
	if !strings.Contains(ansi.Strip(model.View().Content), "Run active: config edits and Save/Load are locked") {
		t.Fatalf("active-run configuration lock was not visible: %s", ansi.Strip(model.View().Content))
	}
	for model.configScroll > 0 {
		model, _ = pressControlPaneKey(t, model, tea.KeyPgUp)
	}
	if model.configScroll != 0 || !strings.Contains(ansi.Strip(model.View().Content),
		"configuration edits and Save/Load are locked") {
		t.Fatalf("active configuration could not be inspected while locked: scroll=%d view=%s",
			model.configScroll, ansi.Strip(model.View().Content))
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPgDown)
	if model.input.Value() != "https://discovery.example/" {
		t.Fatal("scrolling active configuration changed its draft")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	next, _ = model.Update(tea.PasteMsg{Content: "https://edited.example/"})
	model = next.(ControlPaneModel)
	if model.area != controlPaneReport || model.input.Value() != "https://discovery.example/" {
		t.Fatal("active discovery did not allow area navigation with read-only configuration")
	}
	next, _ = model.Update(tea.WindowSizeMsg{Width: 79, Height: 24})
	model = next.(ControlPaneModel)
	if !strings.Contains(model.View().Content, "80 columns by 25 rows") {
		t.Fatal("small terminal did not show resize guidance during discovery")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'x', Mod: tea.ModCtrl})
	if !model.running || model.cancelDiscovery == nil {
		t.Fatal("Ctrl+X did not leave the active discovery in its cancellable state after resize")
	}
	select {
	case message := <-done:
		next, _ = model.Update(message)
		model = next.(ControlPaneModel)
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled discovery did not return its retained observations")
	}
	if service.discoveryCalls != 1 || service.calls != 0 || !service.cancelled {
		t.Fatalf("discovery did not use the cancelled context without making an HTTPS request: discovery=%d HTTPS=%d cancelled=%t",
			service.discoveryCalls, service.calls, service.cancelled)
	}
	if model.running || model.area != controlPaneReport || model.discovery == nil {
		t.Fatal("discovery completion did not retain its result in the selected area")
	}
	next, _ = model.Update(tea.WindowSizeMsg{Width: 80, Height: 25})
	model = next.(ControlPaneModel)
	if view := model.View().Content; !strings.Contains(view, "Discovery cancelled") {
		t.Fatalf("cancellation was not labeled in persistent status: %s", view)
	}
	model = expandReportSection(t, model, "Discovery")
	for _, section := range model.reportSections() {
		if strings.HasPrefix(section.title, "Attempt ") {
			model = expandReportSection(t, model, section.title)
		}
	}
	model.reportScroll = 0
	view = model.View().Content
	for range 50 {
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'd', Mod: tea.ModCtrl})
		view += model.View().Content
	}
	for _, expected := range []string{
		"Discovery cancelled", "accepted", "rejected",
		"inconclusive", "local limitation", "rejection", "non-support",
	} {
		if !strings.Contains(view, expected) {
			t.Errorf("discovery report omitted %q: %s", expected, view)
		}
	}
}

func TestControlPaneDiscoveryConfigurationPersistenceAndTrust(t *testing.T) {
	service := &controlPaneDiscoveryService{discoveryResult: httpscheck.DiscoveryResult{}}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://saved-discovery.example/")
	model.tlsInputs[0].SetValue("1.2")
	model.tlsInputs[1].SetValue("1.3")
	model.tlsInputs[7].SetValue("1.2,1.3")
	model.trust = trustUnverified
	path := filepath.Join(controlPaneTestDirectory(t), "discovery-config.json")

	model = switchControlPaneOperation(t, model)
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
	if saved.Operation != testconfig.DiscoveryOperation ||
		saved.URL != "https://saved-discovery.example/" ||
		saved.TrustPolicy != testconfig.TrustUnverified ||
		saved.DiscoveryVersions != "1.2,1.3" ||
		saved.TLS.Minimum != "1.2" || saved.TLS.Maximum != "1.3" {
		t.Fatalf("discovery operation and inputs were not persisted: %+v", saved)
	}

	model.input.SetValue("https://edited.example/")
	model.tlsInputs[7].SetValue("1.3")
	model.trust = trustSystem
	for model.focus != controlPaneLoadFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = replaceControlPanePath(t, model, path)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.configOperation != testconfig.DiscoveryOperation ||
		model.input.Value() != "https://saved-discovery.example/" ||
		model.tlsInputs[7].Value() != "1.2,1.3" ||
		model.trust != trustUnverified ||
		!strings.Contains(model.View().Content, "UNVERIFIED") {
		t.Fatalf("loaded discovery configuration did not restore inputs and trust warning: %s", model.View().Content)
	}
	if service.calls != 0 || service.discoveryCalls != 0 || model.running {
		t.Fatal("loading a discovery configuration initiated network activity")
	}

	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil || !model.runUnverified || model.trust != trustSystem {
		t.Fatal("unverified discovery did not warn and reset editable trust to system")
	}
	if !strings.Contains(model.View().Content, "UNVERIFIED") {
		t.Fatal("active unverified discovery was not prominently identified")
	}
	if service.calls != 0 {
		t.Fatal("discovery used the HTTPS operation")
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if service.discoveryCalls != 1 || !service.discoveryConfig.Config.SkipVerification ||
		service.discoveryConfig.Config.TrustOnlyCustomRoots ||
		len(service.discoveryConfig.Versions) != 2 ||
		service.discoveryConfig.Versions[0] != tls.VersionTLS12 ||
		service.discoveryConfig.Versions[1] != tls.VersionTLS13 {
		t.Fatalf("discovery ignored selected TLS versions or trust policy: %+v", service.discoveryConfig)
	}
}

func TestControlPaneInvalidDiscoveryPreservesPriorReport(t *testing.T) {
	service := &controlPaneDiscoveryService{}
	model := NewControlPaneModel(service)
	model.configOperation = testconfig.DiscoveryOperation
	model.input.SetValue("https://discovery.example/")
	model.tlsInputs[7].SetValue("1.2")
	previous := &httpscheck.DiscoveryResult{
		Observations: []httpscheck.DiscoveryObservation{
			{Version: tls.VersionTLS12, Outcome: httpscheck.DiscoveryAccepted},
		},
	}
	model.discovery = previous
	model.tlsInputs[7].SetValue("invalid")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || model.running || model.discovery != previous ||
		!strings.Contains(model.validation, "invalid discovery version") {
		t.Fatalf("invalid discovery config started or replaced the prior report: cmd=%t running=%t validation=%q",
			command != nil, model.running, model.validation)
	}
	if service.discoveryCalls != 0 || service.calls != 0 {
		t.Fatal("invalid discovery configuration reached a service")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	view := ""
	for range 10 {
		view += model.View().Content
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'd', Mod: tea.ModCtrl})
	}
	if !strings.Contains(view, "accepted") {
		t.Fatal("prior discovery observations were lost after invalid input")
	}
}

func TestControlPaneDiscoveryUsesConfiguredTLSWithoutHTTP(t *testing.T) {
	requests := 0
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests++
	}))
	defer fixture.Close()
	fixtureCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Certificate().Raw})
	service := &controlPaneDiscoveryService{
		discover: func(ctx context.Context, config httpscheck.DiscoveryConfig) httpscheck.DiscoveryResult {
			return httpscheck.NewService().Discover(ctx, config)
		},
	}
	model := NewControlPaneModel(service)
	model.input.SetValue(fixture.URL)
	model.tlsInputs[0].SetValue("1.2")
	model.tlsInputs[1].SetValue("1.2")
	model.tlsInputs[2].SetValue("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
	model.tlsInputs[7].SetValue("1.2")
	model.selectedGroups[0] = true
	model.defaultGroupSelected = false
	model.trust = trustCustomOnly
	model.hasEmbeddedCA = true
	model.embeddedCAPEM = fixtureCA
	model = switchControlPaneOperation(t, model)
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatal("configured local discovery was not started")
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if service.discoveryCalls != 1 || service.calls != 0 || requests != 0 {
		t.Fatalf("discovery used the HTTPS operation: discovery=%d HTTPS=%d HTTP requests=%d",
			service.discoveryCalls, service.calls, requests)
	}
	config := service.discoveryConfig
	if len(config.Versions) != 1 || config.Versions[0] != tls.VersionTLS12 ||
		config.Config.TLS.MinVersion != tls.VersionTLS12 ||
		config.Config.TLS.MaxVersion != tls.VersionTLS12 ||
		len(config.Config.TLS.CipherSuites) != 1 ||
		config.Config.TLS.CipherSuites[0] != tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 ||
		len(config.Config.TLS.Groups) != 1 || config.Config.TLS.Groups[0] != tls.X25519 ||
		!config.Config.TrustOnlyCustomRoots ||
		string(config.Config.AdditionalCAPEM) != string(fixtureCA) {
		t.Fatalf("configured TLS and trust choices did not reach discovery: %+v", config)
	}
	if model.discovery == nil || len(model.discovery.Observations) != 1 ||
		model.discovery.Observations[0].Outcome != httpscheck.DiscoveryAccepted {
		t.Fatalf("the local TLS fixture did not produce an accepted handshake: %+v", model.discovery)
	}
}

func TestControlPaneRequiresFocusedStartAndReportsResult(t *testing.T) {
	service := &controlPaneTestService{result: httpscheck.Result{
		TLS:          httpscheck.TLSResult{Status: httpscheck.StatusSucceeded, Version: "TLS 1.3"},
		Verification: httpscheck.VerificationResult{Status: httpscheck.StatusSucceeded},
		HTTP:         httpscheck.HTTPResult{Status: httpscheck.StatusSucceeded, StatusCode: http.StatusOK},
	}}
	model := NewControlPaneModel(service)
	_ = model.Init()

	if service.calls != 0 {
		t.Fatal("startup initiated an HTTPS request")
	}
	view := ansi.Strip(model.View().Content)
	for _, expected := range []string{
		"Configuration", "Execution", "Report", "Operation:", "Trust:",
		"Tab/Shift+Tab", "Left/Right: text editing",
	} {
		if !strings.Contains(view, expected) {
			t.Fatalf("initial pane omitted %q: %s", expected, view)
		}
	}

	model.input.SetValue("https://example.test/")
	next, command := model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(ControlPaneModel)
	if command != nil || service.calls != 0 {
		t.Fatal("Enter in the URL input initiated an HTTPS request")
	}

	next, command = model.Update(tea.KeyPressMsg{Code: tea.KeyF3})
	model = next.(ControlPaneModel)
	if command != nil || service.calls != 0 {
		t.Fatal("area navigation initiated an HTTPS request")
	}
	next, command = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(ControlPaneModel)
	if command != nil || service.calls != 0 {
		t.Fatal("Enter outside the focused Start button initiated a request")
	}
	next, command = model.Update(tea.KeyPressMsg{Code: tea.KeyF2})
	model = next.(ControlPaneModel)
	model = focusControlPaneStart(t, model)
	next, command = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(ControlPaneModel)
	if command == nil || service.calls != 0 {
		t.Fatal("activating the focused Start button did not schedule exactly one request")
	}
	if !strings.Contains(model.View().Content, "Running") || !strings.Contains(model.View().Content, "Execution") {
		t.Fatalf("the running state was not shown in Execution: %s", model.View().Content)
	}
	if _, duplicate := model.Update(tea.KeyPressMsg{Code: tea.KeyEnter}); duplicate != nil {
		t.Fatal("a second start was accepted while the first operation was running")
	}
	if service.calls != 0 {
		t.Fatal("the service ran before Bubble Tea executed its command")
	}

	model, _ = applyControlPaneCommand(t, model, command)
	if service.calls != 1 || service.config.URL != "https://example.test/" {
		t.Fatalf("service calls/config = %d/%+v", service.calls, service.config)
	}
	if service.config.SkipVerification || service.config.TrustOnlyCustomRoots ||
		service.config.CustomCARequested || len(service.config.AdditionalCAPEM) != 0 ||
		service.config.MaxResponseBytes != 0 {
		t.Fatalf("the basic HTTPS pane changed safe defaults: %+v", service.config)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model = expandReportSection(t, model, "Outcome")
	view = ""
	for range 10 {
		view += model.View().Content
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'd', Mod: tea.ModCtrl})
	}
	if !strings.Contains(view, "Target: https://example.test/") ||
		!strings.Contains(view, "HTTP: succeeded (200)") ||
		!strings.Contains(view, "TLS 1.3") {
		t.Fatalf("the completed report omitted its outcome: %s", view)
	}
}

func TestControlPaneExposesHTTPSConfigurationControls(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	view := model.View().Content
	if strings.Contains(view, "unavailable") {
		t.Fatalf("full HTTPS controls are still advertised as unavailable: %s", view)
	}
	for _, field := range []struct {
		focus int
		label string
	}{
		{controlPaneMinimumFocus, "TLS versions:"},
		{controlPaneCipherFocus, "Cipher suites ≤1.2:"},
		{controlPaneTLS13CipherFocus, "TLS 1.3 cipher suites:"},
		{controlPaneLegacyFocus, "Allow legacy TLS 1.0/1.1:"},
		{controlPaneInsecureFocus, "Allow insecure cipher suites:"},
		{controlPaneHybridFocus, "Disable hybrid key exchange:"},
	} {
		model.setFocus(field.focus)
		if !strings.Contains(model.View().Content, field.label) {
			t.Errorf("focusing %q did not scroll it into view: %s", field.label, model.View().Content)
		}
	}
	for model.focus != controlPaneGroupsEditFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	view = model.View().Content
	assertControlPaneFitsMinimumTerminal(t, model)
	for _, expected := range controlPaneGroupNames {
		if !strings.Contains(view, expected) {
			t.Errorf("group multi-select omitted %q: %s", expected, view)
		}
	}
	model, _ = pressControlPaneKey(t, model, 'e')
	model, _ = pressControlPaneKey(t, model, ' ')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.defaultGroupSelected || !model.selectedGroups[0] || model.tlsInputs[5].Value() != "X25519" {
		t.Fatal("selecting a group did not replace the exclusive default selection")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'd')
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !model.defaultGroupSelected || !model.selectedGroups[0] || model.tlsInputs[5].Value() != "default" {
		t.Fatal("switching to defaults did not retain the prior explicit group")
	}
	for model.focus != controlPaneTrustFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.trust != trustSystemAndCustom {
		t.Fatalf("trust control did not advance to system + custom CA: %s", model.trust)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'l', Mod: tea.ModCtrl})
	if !model.catalog || !strings.Contains(model.View().Content, "Implemented TLS") {
		t.Fatal("Ctrl+L did not expose the cipher-suite catalog")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'n', Mod: tea.ModCtrl})
	if model.catalogPage != 1 || !strings.Contains(model.View().Content, "page 2/") {
		t.Fatal("Ctrl+N did not advance the cipher-suite catalog")
	}
	for model.focus != controlPaneSaveFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	if !strings.Contains(model.View().Content, "Save configuration") {
		t.Fatal("save action was not keyboard reachable")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	if model.focus != controlPaneLoadFocus || !strings.Contains(model.View().Content, "Load configuration") {
		t.Fatalf("load action was not keyboard reachable: focus=%d\n%s", model.focus, model.View().Content)
	}
}

func TestControlPaneMapsTLSAndCustomTrustIntoHTTPSRun(t *testing.T) {
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer fixture.Close()
	fixtureCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Certificate().Raw})

	serviceCalls := 0
	var observed httpscheck.Config
	service := controlPaneServiceFunc(func(ctx context.Context, config httpscheck.Config) httpscheck.Result {
		serviceCalls++
		observed = config
		return httpscheck.NewService().Run(ctx, config)
	})
	model := NewControlPaneModel(service)
	model.input.SetValue(fixture.URL)
	model.tlsInputs[0].SetValue("1.2")
	model.tlsInputs[1].SetValue("1.2")
	model.tlsInputs[2].SetValue("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
	model.tlsInputs[3].SetValue("yes")
	model.tlsInputs[4].SetValue("yes")
	model.tlsInputs[6].SetValue("yes")
	model.trust = trustCustomOnly
	model.hasEmbeddedCA = true
	model.embeddedCAPEM = fixtureCA
	model.selectedGroups[0] = true
	model.defaultGroupSelected = false
	model.syncGroupInput()
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatal("configured HTTPS request did not start")
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if serviceCalls != 1 {
		t.Fatalf("service calls = %d, want one configured HTTPS test", serviceCalls)
	}
	got := observed
	if !got.TrustOnlyCustomRoots || got.SkipVerification || !got.CustomCARequested ||
		string(got.AdditionalCAPEM) != string(fixtureCA) ||
		got.TLS.MinVersion != tls.VersionTLS12 || got.TLS.MaxVersion != tls.VersionTLS12 ||
		!got.TLS.AllowLegacy || !got.TLS.AllowInsecureCiphers ||
		len(got.TLS.CipherSuites) != 1 || got.TLS.CipherSuites[0] != tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 ||
		!got.TLS.DisableHybrid || len(got.TLS.Groups) != 1 || got.TLS.Groups[0] != tls.X25519 {
		t.Fatalf("configured HTTPS values were not applied to the service: %+v", got)
	}
	if model.result == nil || model.result.Verification.Status != httpscheck.StatusSucceeded ||
		model.result.TLS.Version != "TLS 1.2" ||
		model.result.TLS.CipherSuite != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" ||
		!model.result.TLS.NegotiatedGroup.Available || model.result.TLS.NegotiatedGroup.Value != "X25519" {
		t.Fatalf("custom-root HTTPS run did not negotiate requested parameters: %+v", model.result)
	}
}

func TestControlPaneUnverifiedRunWarnsAndResetsTrust(t *testing.T) {
	service := &controlPaneTestService{result: httpscheck.Result{
		Verification: httpscheck.VerificationResult{Status: httpscheck.StatusUnverified},
		HTTP:         httpcheckSuccess(),
	}}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.trust = trustUnverified
	if !strings.Contains(model.View().Content, "UNVERIFIED") {
		t.Fatal("configuration did not warn before an unverified run")
	}
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil || !model.runUnverified || model.trust != trustSystem {
		t.Fatal("unverified start did not mark the run and reset editable trust to system")
	}
	if view := model.View().Content; !strings.Contains(view, "UNVERIFIED") {
		t.Fatalf("active unverified run was not prominently identified: %s", view)
	}
	assertControlPaneFitsMinimumTerminal(t, model)
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	if view := model.View().Content; !strings.Contains(view, "UNVERIFIED") {
		t.Fatalf("unverified report was not prominently identified: %s", view)
	}
	if service.calls != 1 || !service.config.SkipVerification || service.config.CustomCARequested {
		t.Fatalf("unverified settings were not honored: calls=%d config=%+v", service.calls, service.config)
	}
}

func TestControlPaneOnlyRequiresCAFileForCustomTrust(t *testing.T) {
	missingCA := filepath.Join(controlPaneTestDirectory(t), "missing-ca.pem")
	service := &controlPaneTestService{result: httpscheck.Result{HTTP: httpcheckSuccess()}}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.caInput.SetValue(missingCA)
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatal("unused CA path blocked a system-trust request")
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if service.calls != 1 {
		t.Fatal("system-trust request did not reach service")
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF2})
	model.trust = trustCustomOnly
	model.result = &httpscheck.Result{HTTP: httpcheckSuccess()}
	prior := model.result
	model = focusControlPaneStart(t, model)
	model, command = pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || service.calls != 1 ||
		!strings.Contains(model.validation, "could not open CA file") || model.result != prior {
		t.Fatalf("missing custom CA did not fail safely: cmd=%t calls=%d validation=%q",
			command != nil, service.calls, model.validation)
	}
}

func TestControlPaneSavesAndLoadsHTTPSConfigurationWithoutRunning(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://saved.example/path")
	model.trust = trustUnverified
	model.tlsInputs[0].SetValue("1.2")
	model.tlsInputs[1].SetValue("1.3")
	model.tlsInputs[2].SetValue("default")
	model.tlsInputs[6].SetValue("yes")
	model.selectedGroups[0], model.selectedGroups[1] = true, true
	model.defaultGroupSelected = false
	model.syncGroupInput()
	path := filepath.Join(controlPaneTestDirectory(t), "https-config.json")

	for model.focus != controlPaneSaveFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	assertControlPaneFitsMinimumTerminal(t, model)
	if view := strings.Join(strings.Fields(strings.ReplaceAll(ansi.Strip(model.View().Content), "│", " ")), " "); !strings.Contains(view, "sensitive data") ||
		!strings.Contains(view, "Configuration file:") {
		t.Fatalf("guarded save prompt was not shown: %s", view)
	}
	model, _ = pasteControlPaneText(t, model, path)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.persistence.mode != persistenceInactive || !strings.Contains(model.persistence.status, "saved") {
		t.Fatalf("save did not complete through the control pane: %s", model.persistence.status)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("saved configuration permissions = %o, want 600", info.Mode().Perm())
	}
	saved, err := testconfig.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Operation != testconfig.HTTPSOperation || saved.URL != "https://saved.example/path" ||
		saved.TrustPolicy != testconfig.TrustUnverified || saved.TLS.Groups != "X25519,CurveP256" ||
		saved.TLS.DisableHybrid != "yes" {
		t.Fatalf("saved HTTPS inputs were not preserved: %+v", saved)
	}

	model.input.SetValue("https://edited.example/")
	model.trust = trustSystem
	model.tlsInputs[5].SetValue("default")
	for model.focus != controlPaneLoadFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = replaceControlPanePath(t, model, path)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.input.Value() != "https://saved.example/path" ||
		model.trust != trustUnverified ||
		model.tlsInputs[5].Value() != "X25519,CurveP256" ||
		!strings.Contains(model.View().Content, "UNVERIFIED") {
		t.Fatalf("load did not restore HTTPS settings and warning: %s", model.View().Content)
	}
	if service.calls != 0 || model.running {
		t.Fatal("loading a configuration initiated a network request")
	}
}

func TestControlPaneDirtyLoadRequiresDiscardConfirmation(t *testing.T) {
	path := filepath.Join(controlPaneTestDirectory(t), "candidate.json")
	config := testconfig.Config{
		FormatVersion: testconfig.CurrentFormatVersion,
		Operation:     testconfig.HTTPSOperation,
		URL:           "https://loaded.example/",
		TrustPolicy:   testconfig.TrustSystem,
	}
	if err := testconfig.Save(path, config, false); err != nil {
		t.Fatal(err)
	}
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("invalid draft")
	for model.focus != controlPaneLoadFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pasteControlPaneText(t, model, path)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !strings.Contains(model.View().Content, "Discard") || model.input.Value() != "invalid draft" {
		t.Fatalf("dirty load did not request confirmation: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
	if model.input.Value() != "invalid draft" {
		t.Fatal("cancelling discarded the draft")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = replaceControlPanePath(t, model, path)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.input.Value() != config.URL || service.calls != 0 {
		t.Fatalf("confirmed load failed or ran a request: %q, %d", model.input.Value(), service.calls)
	}
}

func TestControlPaneInvalidLoadPreservesDraft(t *testing.T) {
	dir := controlPaneTestDirectory(t)
	for name, contents := range map[string]string{
		"malformed":   `{`,
		"unknown":     `{"format_version":1,"operation":"https","backend":"go","url":"https://example.test/","trust_policy":"system","tls":{"minimum":"","maximum":"","cipher_suites":"","allow_legacy":"","allow_insecure":"","groups":"","disable_hybrid":""},"unexpected":true}`,
		"unsupported": `{"format_version":999,"operation":"https","backend":"go","url":"https://example.test/","trust_policy":"system","tls":{"minimum":"","maximum":"","cipher_suites":"","allow_legacy":"","allow_insecure":"","groups":"","disable_hybrid":""}}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name+".json")
			if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
			service := &controlPaneTestService{}
			model := NewControlPaneModel(service)
			model.input.SetValue("draft")
			for model.focus != controlPaneLoadFocus {
				model, _ = pressControlPaneKey(t, model, tea.KeyTab)
			}
			model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
			model, _ = pasteControlPaneText(t, model, path)
			model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
			if model.input.Value() != "draft" || model.persistence.mode != persistenceInactive ||
				model.persistence.status == "" || service.calls != 0 {
				t.Fatalf("invalid load changed form or started a request: %q, %q", model.input.Value(), model.persistence.status)
			}
		})
	}
}

func TestControlPaneNavigationAndCancelledSelectionLeaveBaselineClean(t *testing.T) {
	dir := controlPaneTestDirectory(t)
	path := filepath.Join(dir, "config.json")
	model := NewControlPaneModel(&controlPaneTestService{})
	model.input.SetValue("https://example.test/")
	for model.focus != controlPaneSaveFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pasteControlPaneText(t, model, path)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	for model.focus != controlPaneVersionsEditFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeySpace)
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
	for model.focus != controlPaneLoadFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = replaceControlPanePath(t, model, path)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.persistence.mode != persistenceInactive || !strings.Contains(model.persistence.status, "Loaded ") {
		t.Fatalf("cancelled selection was treated as a form edit: %s", model.View().Content)
	}
}

func TestControlPaneConfigurationPathCanBeEnteredBeforeSave(t *testing.T) {
	path := filepath.Join(controlPaneTestDirectory(t), "config.json")
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	for model.focus != controlPaneConfigPathFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'x', Text: "x"})
	if model.persistence.path.Value() != "x" {
		t.Fatal("configuration path did not accept keyboard input")
	}
	model, _ = replaceControlPanePath(t, model, path)
	if service.calls != 0 {
		t.Fatal("typing a path started a request")
	}
	for model.focus != controlPaneSaveFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if _, err := testconfig.Load(path); err != nil {
		t.Fatalf("save did not use entered configuration path: %v", err)
	}
}

func TestControlPanePersistenceMouseAndKeyboardAtMinimumSize(t *testing.T) {
	path := filepath.Join(controlPaneTestDirectory(t), "config.json")
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model, _ = pasteControlPaneText(t, model, "https://example.test/")
	for model.focus != controlPaneConfigPathFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pasteControlPaneText(t, model, path)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	assertControlPaneFitsMinimumTerminal(t, model)
	lines := strings.Split(ansi.Strip(model.View().Content), "\n")
	row := findRenderedRow(t, lines, "Save configuration")
	col := strings.Index(lines[row], "Save configuration")
	next, _ := model.Update(tea.MouseClickMsg{X: col + 3, Y: row, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	for model.focus != controlPaneURLFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = replaceControlPanePath(t, model, "https://draft.test/")
	for model.focus != controlPaneLoadFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	lines = strings.Split(ansi.Strip(model.View().Content), "\n")
	row = findRenderedRow(t, lines, "Load configuration")
	col = strings.Index(lines[row], "Load configuration")
	next, _ = model.Update(tea.MouseClickMsg{X: col + 3, Y: row, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	lines = strings.Split(ansi.Strip(model.View().Content), "\n")
	row = findRenderedRow(t, lines, "Cancel")
	col = ansi.StringWidth(lines[row][:strings.Index(lines[row], "Cancel")])
	next, _ = model.Update(tea.MouseClickMsg{X: col + 3, Y: row, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	if model.input.Value() != "https://draft.test/" || service.calls != 0 {
		t.Fatal("mouse cancellation did not preserve the draft without running")
	}
}

func TestControlPaneRoundTripsRetainedSelections(t *testing.T) {
	dir := controlPaneTestDirectory(t)
	source, destination := filepath.Join(dir, "source.json"), filepath.Join(dir, "saved.json")
	config := testconfig.Config{
		FormatVersion: testconfig.CurrentFormatVersion,
		Operation:     testconfig.HTTPSOperation, Backend: httpscheck.BackendGo,
		URL: "https://example.test/", TrustPolicy: testconfig.TrustSystem,
		TLS: testconfig.TLSSettings{
			VersionMode: "explicit", Versions: "1.3", VersionInitialized: true,
			CipherMode: "explicit", CipherSuites: "TLS_FUTURE_SUITE", CipherInitialized: true,
			TLS13CipherSuiteMode: "default", TLS13CipherSuites: "TLS_AES_128_GCM_SHA256", TLS13CipherSuiteInitialized: true,
			GroupMode: "default", Groups: "default", GroupSelections: "X25519",
			SignatureMode: "default", SignatureSchemes: "ed25519", SignatureInitialized: true,
			AllowLegacy: "yes", AllowInsecure: "no", DisableHybrid: "yes",
		},
	}
	if err := testconfig.Save(source, config, false); err != nil {
		t.Fatal(err)
	}
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	for model.focus != controlPaneLoadFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pasteControlPaneText(t, model, source)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	for model.focus != controlPaneSaveFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = replaceControlPanePath(t, model, destination)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	saved, err := testconfig.Load(destination)
	if err != nil {
		t.Fatalf("resave failed: %s: %v", model.persistence.status, err)
	}
	if !reflect.DeepEqual(saved, config) {
		t.Fatalf("retained form changed: got %#v, want %#v", saved, config)
	}
	if service.calls != 0 {
		t.Fatal("loading or saving started a request")
	}
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("inactive retained cipher blocked deliberate Start: %s", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if service.calls != 1 || service.config.TLS.CipherSuites != nil {
		t.Fatal("Start did not preserve the active TLS 1.3-only offer")
	}
}

func TestControlPaneCAReplacementFailurePreservesEmbeddedMaterial(t *testing.T) {
	dir := controlPaneTestDirectory(t)
	ca := persistenceTestCA(t)
	source := filepath.Join(dir, "source.json")
	config := testconfig.Config{
		FormatVersion: testconfig.CurrentFormatVersion, Operation: testconfig.HTTPSOperation,
		URL: "https://example.test/", TrustPolicy: testconfig.TrustCustomOnly, AdditionalCAPEM: ca,
	}
	if err := testconfig.Save(source, config, false); err != nil {
		t.Fatal(err)
	}
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	for model.focus != controlPaneLoadFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pasteControlPaneText(t, model, source)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	for model.focus != controlPaneCAFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pasteControlPaneText(t, model, filepath.Join(dir, "missing.pem"))
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !strings.Contains(model.View().Content, "could not open CA file") {
		t.Fatalf("replacement error not reported: %s", model.View().Content)
	}
	saved, err := model.configurationForSave()
	if err != nil || !reflect.DeepEqual(saved.AdditionalCAPEM, ca) {
		t.Fatalf("failed replacement lost material: %v", err)
	}
	invalidPath := filepath.Join(dir, "invalid.pem")
	if err := os.WriteFile(invalidPath, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for model.focus != controlPaneCAFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = replaceControlPanePath(t, model, invalidPath)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	saved, err = model.configurationForSave()
	if err != nil || !reflect.DeepEqual(saved.AdditionalCAPEM, ca) ||
		!strings.Contains(model.View().Content, "CA replacement failed") {
		t.Fatalf("invalid replacement lost material or lacked feedback: %v", err)
	}
	replacement := persistenceTestCA(t)
	replacementPath := filepath.Join(dir, "replacement.pem")
	if err := os.WriteFile(replacementPath, replacement, 0o600); err != nil {
		t.Fatal(err)
	}
	for model.focus != controlPaneCAFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = replaceControlPanePath(t, model, replacementPath)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !strings.Contains(model.View().Content, "CA material replaced") {
		t.Fatalf("replacement success not reported: %s", model.View().Content)
	}
	if err := os.Remove(replacementPath); err != nil {
		t.Fatal(err)
	}
	saved, err = model.configurationForSave()
	if err != nil || !reflect.DeepEqual(saved.AdditionalCAPEM, replacement) {
		t.Fatalf("replacement did not survive source removal: %v", err)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl})
	for model.focus != controlPaneCAFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	if !strings.Contains(model.View().Content, "(inactive") {
		t.Fatalf("inactive CA status is missing: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl})
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("start rejected retained CA: %s", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if service.calls != 1 || !reflect.DeepEqual(service.config.AdditionalCAPEM, replacement) {
		t.Fatal("deliberate start did not use retained replacement material")
	}
}

func TestControlPaneSavingFileCAKeepsMaterialWhenSourceDisappears(t *testing.T) {
	dir := controlPaneTestDirectory(t)
	caPath, first, second := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "first.json"), filepath.Join(dir, "second.json")
	ca := persistenceTestCA(t)
	if err := os.WriteFile(caPath, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	model := NewControlPaneModel(&controlPaneTestService{})
	model.input.SetValue("https://example.test/")
	for model.focus != controlPaneTrustFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	for model.focus != controlPaneCAFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pasteControlPaneText(t, model, caPath)
	for model.focus != controlPaneSaveFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pasteControlPaneText(t, model, first)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if err := os.Remove(caPath); err != nil {
		t.Fatal(err)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = replaceControlPanePath(t, model, second)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	config, err := testconfig.Load(second)
	if err != nil || !reflect.DeepEqual(config.AdditionalCAPEM, ca) {
		t.Fatalf("resave after CA source removal failed: %v, %s", err, model.persistence.status)
	}
}

func TestControlPaneLoadsDiscoveryConfigurationWithoutRunning(t *testing.T) {
	directory := controlPaneTestDirectory(t)
	path := filepath.Join(directory, "discovery-config.json")
	discovery := testconfig.Config{
		FormatVersion:     testconfig.CurrentFormatVersion,
		Operation:         testconfig.DiscoveryOperation,
		URL:               "https://discovery.example/",
		TrustPolicy:       testconfig.TrustSystem,
		TLS:               testconfig.TLSSettings{},
		DiscoveryVersions: "1.3",
	}
	if err := testconfig.Save(path, discovery, false); err != nil {
		t.Fatal(err)
	}

	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://keep.example/")
	model.reportURL = "https://previous.example/"
	model.result = &httpscheck.Result{HTTP: httpcheckSuccess()}
	for model.focus != controlPaneLoadFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pasteControlPaneText(t, model, path)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.configOperation != testconfig.DiscoveryOperation ||
		model.input.Value() != "https://discovery.example/" ||
		model.tlsInputs[7].Value() != "1.3" ||
		model.reportURL != "https://previous.example/" ||
		model.result == nil || !strings.Contains(model.persistence.status, "Loaded discovery configuration") {
		t.Fatalf("discovery config did not restore its inputs while retaining the prior report: status=%q view=%s",
			model.persistence.status, model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model = expandReportSection(t, model, "Outcome")
	if !strings.Contains(model.View().Content, "HTTP: succeeded (200)") {
		t.Fatalf("loading discovery configuration lost the prior report: %s", model.View().Content)
	}
	if service.calls != 0 || model.running {
		t.Fatalf("loading discovery configuration started a network operation: calls=%d running=%t",
			service.calls, model.running)
	}
}

func TestControlPaneSaveRequiresOverwriteConfirmationAndShowsFilesystemErrors(t *testing.T) {
	directory := controlPaneTestDirectory(t)
	path := filepath.Join(directory, "existing.json")
	initial := testconfig.Config{
		FormatVersion: testconfig.CurrentFormatVersion,
		Operation:     testconfig.HTTPSOperation,
		URL:           "https://before.example/",
		TrustPolicy:   testconfig.TrustSystem,
	}
	if err := testconfig.Save(path, initial, false); err != nil {
		t.Fatal(err)
	}

	model := NewControlPaneModel(&controlPaneTestService{})
	model.input.SetValue("https://after.example/")
	for model.focus != controlPaneSaveFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pasteControlPaneText(t, model, path)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.persistence.mode != persistenceConfirmOverwrite ||
		!strings.Contains(model.View().Content, "Overwrite") {
		t.Fatalf("existing configuration was not guarded by overwrite confirmation: %s", model.View().Content)
	}
	before, err := testconfig.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if before.URL != initial.URL {
		t.Fatal("existing configuration changed before overwrite confirmation")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
	if model.persistence.mode != persistenceInactive {
		t.Fatal("Escape did not cancel overwrite confirmation")
	}
	afterCancel, err := testconfig.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if afterCancel.URL != initial.URL {
		t.Fatal("cancelled overwrite changed the existing file")
	}

	for model.focus != controlPaneSaveFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = replaceControlPanePath(t, model, path)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	replaced, err := testconfig.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if replaced.URL != "https://after.example/" {
		t.Fatalf("confirmed overwrite URL = %q", replaced.URL)
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = replaceControlPanePath(t, model, filepath.Join(directory, "missing", "config.json"))
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !strings.Contains(model.persistence.status, "could not create configuration") {
		t.Fatalf("filesystem error was not surfaced: %s", model.View().Content)
	}
}

func TestControlPaneInvalidStartPreservesPreviousReport(t *testing.T) {
	service := &controlPaneTestService{result: httpscheck.Result{
		HTTP: httpcheckSuccess(),
	}}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatal("valid URL was not accepted")
	}
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model = expandReportSection(t, model, "Outcome")
	previousReport := model.View().Content
	if !strings.Contains(previousReport, "HTTP: succeeded (200)") {
		t.Fatalf("valid request did not produce a report: %s", previousReport)
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF2})
	model.input.SetValue("http://example.test/")
	model = focusControlPaneStart(t, model)
	model, command = pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || service.calls != 1 {
		t.Fatal("an invalid URL started a request")
	}
	view := model.View().Content
	if !strings.Contains(view, "Input error:") ||
		!strings.Contains(view, "URL must be an absolute HTTPS") {
		t.Fatalf("validation error was not shown in Configuration: %s", view)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	if view := model.View().Content; !strings.Contains(view, "HTTP: succeeded (200)") {
		t.Fatalf("invalid input destroyed the previous report: %s", view)
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF2})
	model.input.SetValue("https://example.test/")
	model.tlsInputs[0].SetValue("1.3")
	model.tlsInputs[1].SetValue("1.2")
	model = focusControlPaneStart(t, model)
	model, command = pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || service.calls != 1 || !strings.Contains(model.validation, "invalid TLS version range") {
		t.Fatalf("invalid TLS range started a request or lost its validation: cmd=%t calls=%d validation=%q",
			command != nil, service.calls, model.validation)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	if view := model.View().Content; !strings.Contains(view, "HTTP: succeeded (200)") {
		t.Fatalf("invalid TLS range destroyed the previous report: %s", view)
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF2})
	model.tlsInputs[0].SetValue("")
	model.tlsInputs[1].SetValue("")
	model.input.SetValue("https://new.example/")
	model = focusControlPaneStart(t, model)
	model, command = pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil || model.result != nil || !model.running {
		t.Fatal("a valid start did not clear the previous report")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	if view := model.View().Content; !strings.Contains(view, "HTTPS test report pending") {
		t.Fatalf("valid start left the previous report visible: %s", view)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if service.calls != 2 || service.config.URL != "https://new.example/" {
		t.Fatalf("second request calls/config = %d/%+v", service.calls, service.config)
	}
	model = expandReportSection(t, model, "Outcome")
	if view := model.View().Content; !strings.Contains(view, "HTTP: succeeded (200)") {
		t.Fatalf("new report did not become available: %s", view)
	}
}

func TestControlPaneAreaNavigationAndResizeDoNotCancelRun(t *testing.T) {
	service := &controlPaneTestService{result: httpscheck.Result{HTTP: httpcheckSuccess()}}
	model := NewControlPaneModel(service)
	model.width, model.height = 80, 25
	model.input.SetValue("https://example.test/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil || !model.running {
		t.Fatal("explicit start did not enter the running state")
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	if !strings.Contains(model.View().Content, "Report") {
		t.Fatal("area navigation did not select Report during a run")
	}
	next, _ := model.Update(tea.WindowSizeMsg{Width: 79, Height: 24})
	model = next.(ControlPaneModel)
	if !strings.Contains(model.View().Content, "80 columns by 25 rows") || !model.running {
		t.Fatalf("small resize hid guidance or interrupted the active operation: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF2})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	next, _ = model.Update(tea.KeyPressMsg{Code: 'x'})
	model = next.(ControlPaneModel)
	if model.input.Value() != "https://example.test/" {
		t.Fatal("configuration remained editable while the HTTPS request was running")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	next, quit := model.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	model = next.(ControlPaneModel)
	if quit != nil || !model.running || !model.quitConfirm ||
		!strings.Contains(ansi.Strip(model.View().Content), "Enter/Y cancels and quits after cleanup") {
		t.Fatalf("the active operation did not require quit confirmation: cmd=%t running=%t confirm=%t view=%s",
			quit != nil, model.running, model.quitConfirm, ansi.Strip(model.View().Content))
	}
	model, quit = pressControlPaneKey(t, model, tea.KeyEscape)
	if quit != nil || !model.running || model.runCancelling {
		t.Fatal("declining quit interrupted the active request")
	}

	model, _ = applyControlPaneCommand(t, model, command)
	if model.running || !strings.Contains(model.View().Content, "80 columns by 25 rows") {
		t.Fatal("the active request did not complete after resize")
	}
	next, _ = model.Update(tea.WindowSizeMsg{Width: 80, Height: 25})
	model = next.(ControlPaneModel)
	if model.area != controlPaneConfig {
		t.Fatalf("completion changed the selected area to %d", model.area)
	}
}

func TestControlPanePersistenceIsLockedDuringRun(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	next, _ := model.Update(tea.WindowSizeMsg{Width: 160, Height: 70})
	model = next.(ControlPaneModel)
	model, _ = pasteControlPaneText(t, model, "https://example.test/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil || !model.running {
		t.Fatal("start did not enter the running state")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF2})
	for _, label := range []string{"Save configuration", "Load configuration"} {
		lines := strings.Split(ansi.Strip(model.View().Content), "\n")
		row := findRenderedRow(t, lines, label)
		column := strings.Index(lines[row], label)
		next, _ = model.Update(tea.MouseClickMsg{X: column + 3, Y: row, Button: tea.MouseLeft})
		model = next.(ControlPaneModel)
		if model.persistence.mode != persistenceInactive {
			t.Fatalf("%s opened while running", label)
		}
	}
	next, _ = model.Update(tea.PasteMsg{Content: "unexpected"})
	model = next.(ControlPaneModel)
	if model.input.Value() != "https://example.test/" || model.persistence.path.Value() != "" {
		t.Fatal("paste changed configuration while running")
	}
	model, _ = applyControlPaneCommand(t, model, command)
}

func TestControlPaneShowsFailureReport(t *testing.T) {
	service := &controlPaneTestService{result: httpscheck.Result{
		TLS:  httpscheck.TLSResult{Status: httpscheck.StatusFailed},
		HTTP: httpscheck.HTTPResult{Status: httpscheck.StatusNotAttempted},
		Failure: &httpscheck.Failure{
			Stage:   httpscheck.StageTLS,
			Message: "fixture handshake rejected",
		},
	}}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatal("valid URL was not accepted")
	}
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model = expandReportSection(t, model, "Outcome")
	if view := model.View().Content; !strings.Contains(view, "HTTPS test failed at TLS stage") ||
		!strings.Contains(view, "fixture handshake rejected") {
		t.Fatalf("failed HTTPS test report was not shown: %s", view)
	}
}

func TestControlPaneKeyboardNavigationKeepsHorizontalEditing(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	if !model.input.Focused() {
		t.Fatal("URL input is not focused initially")
	}
	next, _ := model.Update(tea.PasteMsg{Content: "https://example.test/"})
	model = next.(ControlPaneModel)
	if model.input.Value() != "https://example.test/" {
		t.Fatal("pasting a URL did not edit the focused input")
	}
	model.input.SetValue("https://example.test/")
	model.input.CursorEnd()
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyLeft})
	if position := model.input.Position(); position != len("https://example.test/")-1 {
		t.Fatalf("Left key moved cursor to %d", position)
	}
	model, _ = pressControlPaneKey(t, model, 'x')
	if model.input.Value() != "https://example.testx/" {
		t.Fatalf("Left did not remain available for text editing: %q", model.input.Value())
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyDown)
	if model.focus != controlPaneTrustFocus {
		t.Fatal("Down did not move focus to the next control")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyUp)
	if model.focus != controlPaneURLFocus {
		t.Fatal("Up did not move focus to the URL field")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	if model.focus != controlPaneTrustFocus {
		t.Fatal("Tab did not move focus to the next control")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	if model.focus != controlPaneURLFocus {
		t.Fatal("Shift+Tab did not move focus to the URL field")
	}
	if service.calls != 0 {
		t.Fatal("URL editing or navigation initiated an HTTPS request")
	}
}

func TestControlPaneFitsMinimumTerminal(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 80, 25
	assertControlPaneFitsMinimumTerminal(t, model)
}

func TestControlPaneResizeGuidanceFitsAndKeepsActiveRunControlsVisible(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 79, 24
	model.running = true
	model.cancelDiscovery = func() {}

	view := model.View().Content
	if !strings.Contains(view, "80 columns by 25 rows") ||
		!strings.Contains(view, "Ctrl+C") ||
		!strings.Contains(view, "Ctrl+X cancels the active operation") {
		t.Fatalf("resize guidance omitted minimum or active-run controls: %s", view)
	}
	for index, line := range strings.Split(view, "\n") {
		if width := lipgloss.Width(line); width > model.width {
			t.Errorf("resize guidance line %d is %d columns, want at most %d: %s",
				index+1, width, model.width, line)
		}
	}
}

func TestDiscoveryAuthorizationWarningIsVisibleBeforeStartAtMinimumSize(t *testing.T) {
	model := NewControlPaneModel(&controlPaneDiscoveryService{})
	model.width, model.height = 80, 25
	model = switchControlPaneOperation(t, model)
	model = focusControlPaneStart(t, model)

	view := strings.Join(strings.Fields(strings.ReplaceAll(ansi.Strip(model.View().Content), "│", " ")), " ")
	for _, expected := range []string{
		"Start server capability discovery",
		"multiple TLS connections (up to 32 in 30 seconds)",
		"no HTTP request",
		"authorized to assess",
		"keep scope limited",
		"rate and impact",
	} {
		if !strings.Contains(view, expected) {
			t.Errorf("minimum-size discovery start view omitted %q: %s", expected, view)
		}
	}
	if strings.Index(view, "WARNING: Discovery") > strings.Index(view, "Start server capability discovery") {
		t.Fatal("discovery warning did not precede the Start action")
	}
	assertControlPaneFitsMinimumTerminal(t, model)
}

func assertControlPaneFitsMinimumTerminal(t *testing.T, model ControlPaneModel) {
	t.Helper()
	view := model.View().Content
	if lines := strings.Split(view, "\n"); len(lines) > 25 {
		t.Fatalf("minimum-size view used %d rows, want at most 25", len(lines))
	}
	for index, line := range strings.Split(view, "\n") {
		if width := lipgloss.Width(line); width > 80 {
			t.Fatalf("minimum-size view line %d is %d columns: %s", index+1, width, line)
		}
	}
}

func TestControlPaneHTTPSFixtureUsesExistingServiceSemantics(t *testing.T) {
	requests := 0
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodGet {
			t.Errorf("request method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/control-pane" {
			t.Errorf("request path = %s, want /control-pane", r.URL.Path)
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("fixture response"))
	}))
	defer fixture.Close()

	fixtureCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Certificate().Raw})
	wrapped := controlPaneServiceFunc(func(ctx context.Context, config httpscheck.Config) httpscheck.Result {
		if config.SkipVerification || config.TrustOnlyCustomRoots || config.CustomCARequested ||
			len(config.AdditionalCAPEM) != 0 {
			t.Errorf("production pane changed system trust defaults: %+v", config)
		}
		config.AdditionalCAPEM = fixtureCA
		return httpscheck.NewService().Run(ctx, config)
	})
	model := NewControlPaneModel(wrapped)
	model.input.SetValue(fixture.URL + "/control-pane")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatal("fixture URL did not start")
	}
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model = expandReportSection(t, model, "Outcome")

	view := model.View().Content
	if requests != 1 || !strings.Contains(view, "HTTP: succeeded (200)") {
		t.Fatalf("local HTTPS fixture was not reported successfully (requests=%d): %s", requests, view)
	}
	if result := model.result; result == nil || result.Verification.Status != httpscheck.StatusSucceeded {
		t.Fatalf("fixture trust verification did not succeed: %+v", result)
	}
}

func TestControlPaneHTTPSFixtureTabJourney(t *testing.T) {
	requestStarted := make(chan struct{})
	releaseRequest := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseRequest) }) }
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(requestStarted)
		<-releaseRequest
		w.Header().Set("X-Private", "fixture-header-secret")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer fixture.Close()
	defer release()

	dir := controlPaneTestDirectory(t)
	caPath := filepath.Join(dir, "fixture-ca.pem")
	configPath := filepath.Join(dir, "fixture-config.json")
	fixtureCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Certificate().Raw})
	if err := os.WriteFile(caPath, fixtureCA, 0o600); err != nil {
		t.Fatal(err)
	}

	model := NewControlPaneModel(httpscheck.NewService())
	model, _ = pasteControlPaneText(t, model, fixture.URL+"/tab-journey?token=fixture-query-secret")
	for model.focus != controlPaneTrustFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	for model.focus != controlPaneCAFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pasteControlPaneText(t, model, caPath)
	for model.focus != controlPaneMinimumFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, '/')
	next, _ := model.Update(tea.PasteMsg{Content: "1.3"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeySpace)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	for model.focus != controlPaneHybridFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	for model.focus != controlPaneSaveFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pasteControlPaneText(t, model, configPath)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !strings.Contains(model.persistence.status, "saved") {
		t.Fatalf("configuration was not saved: %s", model.persistence.status)
	}
	if err := os.Remove(caPath); err != nil {
		t.Fatal(err)
	}
	model = NewControlPaneModel(httpscheck.NewService())
	for model.focus != controlPaneLoadFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pasteControlPaneText(t, model, configPath)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !strings.Contains(strings.ToLower(model.persistence.status), "loaded") || model.versionSelections != "1.2" ||
		model.tlsInputs[6].Value() != "yes" {
		t.Fatalf("saved offer and policy were not restored: status=%q versions=%q hybrid=%q",
			model.persistence.status, model.versionSelections, model.tlsInputs[6].Value())
	}
	for model.focus != controlPaneStartFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	select {
	case <-requestStarted:
		t.Fatal("request started before the Start action")
	default:
	}
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("Start did not schedule the HTTPS request: %s", model.View().Content)
	}
	batch, ok := command().(tea.BatchMsg)
	if !ok || len(batch) < 2 {
		t.Fatal("Start did not schedule the spinner and HTTPS commands")
	}
	done := make(chan tea.Msg, 1)
	go func() { done <- batch[len(batch)-1]() }()
	select {
	case <-requestStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("HTTPS fixture did not receive the request")
	}

	assertTabs := func(view string) {
		t.Helper()
		for _, tab := range []string{"F2 Config", "F3 Execution", "F4 Report"} {
			if !strings.Contains(view, tab) {
				t.Fatalf("persistent tab %q missing: %s", tab, view)
			}
		}
	}
	for _, tab := range []struct {
		key     rune
		marker  string
		content string
	}{
		{tea.KeyF2, "* F2 Config", "Running one HTTPS GET"},
		{tea.KeyF3, "* F3 Execution", "Running one bounded HTTPS GET"},
		{tea.KeyF4, "* F4 Report", "HTTPS test report pending"},
		{tea.KeyF2, "* F2 Config", "Running one HTTPS GET"},
	} {
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tab.key})
		view := ansi.Strip(model.View().Content)
		assertTabs(view)
		if !strings.Contains(view, tab.marker) || !strings.Contains(view, tab.content) {
			t.Fatalf("active request: %s tab not selected or content missing: %s", tab.marker, view)
		}
	}

	release()
	select {
	case message := <-done:
		next, _ := model.Update(message)
		model = next.(ControlPaneModel)
	case <-time.After(5 * time.Second):
		t.Fatal("HTTPS request did not complete")
	}
	view := ansi.Strip(model.View().Content)
	assertTabs(view)
	if !strings.Contains(view, "* F2 Config") {
		t.Fatalf("completion changed the selected tab: %s", view)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF3})
	if view := ansi.Strip(model.View().Content); !strings.Contains(view, "* F3 Execution") {
		t.Fatalf("Execution tab unavailable after completion: %s", view)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model = expandReportSection(t, model, "Outcome")
	if view := ansi.Strip(model.View().Content); !strings.Contains(view, "* F4 Report") ||
		!strings.Contains(view, "HTTP: succeeded (202)") ||
		!strings.Contains(view, fixture.URL+"/tab-journey") {
		t.Fatalf("Report did not show the actual fixture outcome: %s", view)
	}
	if model.result == nil || model.result.Verification.Status != httpscheck.StatusSucceeded ||
		model.result.TLS.Version != "TLS 1.2" {
		t.Fatalf("restored CA or explicit version was not used by the real service: %+v", model.result)
	}
	model, _ = pressControlPaneKey(t, model, '/')
	next, _ = model.Update(tea.PasteMsg{Content: "202"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if view := ansi.Strip(model.View().Content); !strings.Contains(view, "Match 1/") {
		t.Fatalf("real report search did not find the response: %s", view)
	}
	model = focusReportExport(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	exportPath := filepath.Join(dir, "fixture-report.md")
	next, _ = model.Update(tea.PasteMsg{Content: exportPath})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	exported, err := os.ReadFile(exportPath)
	if err != nil || !strings.Contains(string(exported), "[query masked]") ||
		!strings.Contains(string(exported), "[header value masked]") ||
		strings.Contains(string(exported), "fixture-query-secret") ||
		strings.Contains(string(exported), "fixture-header-secret") {
		t.Fatalf("real report was not exported with default privacy: %q, %v", exported, err)
	}
}

type controlPaneServiceFunc func(context.Context, httpscheck.Config) httpscheck.Result

func (f controlPaneServiceFunc) Run(ctx context.Context, config httpscheck.Config) httpscheck.Result {
	return f(ctx, config)
}

func httpcheckSuccess() httpscheck.HTTPResult {
	return httpscheck.HTTPResult{Status: httpscheck.StatusSucceeded, StatusCode: http.StatusOK}
}

func pressControlPaneKey(t *testing.T, model ControlPaneModel, key any) (ControlPaneModel, tea.Cmd) {
	t.Helper()
	var message tea.KeyPressMsg
	switch key := key.(type) {
	case rune:
		message = tea.KeyPressMsg{Code: key, Text: string(key)}
	case int:
		message = tea.KeyPressMsg{Code: rune(key)}
	case tea.KeyPressMsg:
		message = key
	default:
		t.Fatalf("unsupported test key %T", key)
	}
	next, command := model.Update(message)
	return next.(ControlPaneModel), command
}

func focusReportExport(t *testing.T, model ControlPaneModel) ControlPaneModel {
	t.Helper()
	for range len(model.reportSections()) + 3 {
		if model.reportExportFocused {
			return model
		}
		var command tea.Cmd
		model, command = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab})
		if command != nil {
			t.Fatal("focusing the export action unexpectedly started work")
		}
	}
	t.Fatal("could not focus the report export action")
	return model
}

func expandReportSection(t *testing.T, model ControlPaneModel, title string) ControlPaneModel {
	t.Helper()
	if model.reportExportFocused {
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	}
	for range len(model.reportSections()) {
		sections := model.reportSections()
		if sections[model.reportSection].title == title {
			if model.isReportCollapsed(title) {
				model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
			}
			return model
		}
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyRight})
	}
	t.Fatalf("report section %q not found", title)
	return model
}

func applyControlPaneCommand(t *testing.T, model ControlPaneModel, command tea.Cmd) (ControlPaneModel, tea.Msg) {
	t.Helper()
	message := command()
	if batch, ok := message.(tea.BatchMsg); ok {
		var result tea.Msg
		for _, nextCommand := range batch {
			nextMessage := nextCommand()
			if _, isTick := nextMessage.(spinner.TickMsg); isTick {
				continue
			}

			if nextMessage != nil {
				result = nextMessage
			}
		}
		message = result
	}
	if message != nil {
		next, _ := model.Update(message)
		model = next.(ControlPaneModel)
	}
	return model, message
}

func focusControlPaneStart(t *testing.T, model ControlPaneModel) ControlPaneModel {
	t.Helper()
	for model.focus != controlPaneStartFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	return model
}

func focusControlPaneDiscoveryVersions(t *testing.T, model ControlPaneModel) ControlPaneModel {
	t.Helper()
	for model.focus != controlPaneDiscoveryVersionsFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	return model
}

func focusControlPaneOperation(t *testing.T, model ControlPaneModel) ControlPaneModel {
	t.Helper()
	for model.focus != controlPaneOperationFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	}
	return model
}

func switchControlPaneOperation(t *testing.T, model ControlPaneModel) ControlPaneModel {
	t.Helper()
	model = focusControlPaneOperation(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	return model
}

func pasteControlPaneText(t *testing.T, model ControlPaneModel, text string) (ControlPaneModel, tea.Cmd) {
	t.Helper()
	next, command := model.Update(tea.PasteMsg{Content: text})
	return next.(ControlPaneModel), command
}

func replaceControlPanePath(t *testing.T, model ControlPaneModel, path string) (ControlPaneModel, tea.Cmd) {
	t.Helper()
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'a', Mod: tea.ModCtrl})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'k', Mod: tea.ModCtrl})
	return pasteControlPaneText(t, model, path)
}

func controlPaneTestDirectory(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(root, "tui-control-pane-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Errorf("remove test configuration directory: %v", err)
		}
	})
	return directory
}
