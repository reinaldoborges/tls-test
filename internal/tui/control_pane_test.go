package tui

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"charm.land/bubbles/v2/spinner"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

type controlPaneTestService struct {
	calls  int
	config httpscheck.Config
	result httpscheck.Result
}

func (s *controlPaneTestService) Run(_ context.Context, config httpscheck.Config) httpscheck.Result {
	s.calls++
	s.config = config
	return s.result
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
	view := model.View().Content
	for _, expected := range []string{
		"Configuration", "Execution", "Report", "unavailable",
		"Tab/Shift+Tab", "Left/Right: URL editing", "Start",
	} {
		if !strings.Contains(view, expected) {
			t.Fatalf("initial pane omitted %q: %s", expected, view)
		}
	}

	model.urlInput.SetValue("https://example.test/")
	next, command := model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(ControlPaneModel)
	if command != nil || service.calls != 0 {
		t.Fatal("Enter in the URL input initiated an HTTPS request")
	}

	next, command = model.Update(tea.KeyPressMsg{Code: '2', Mod: tea.ModAlt})
	model = next.(ControlPaneModel)
	if command != nil || service.calls != 0 {
		t.Fatal("area navigation initiated an HTTPS request")
	}
	next, command = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(ControlPaneModel)
	if command != nil || service.calls != 0 {
		t.Fatal("Enter outside the focused Start button initiated a request")
	}
	next, command = model.Update(tea.KeyPressMsg{Code: '1', Mod: tea.ModAlt})
	model = next.(ControlPaneModel)
	next, command = model.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	model = next.(ControlPaneModel)
	if command != nil || service.calls != 0 {
		t.Fatal("navigation initiated an HTTPS request")
	}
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
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	if view := model.View().Content; !strings.Contains(view, "Target: https://example.test/") ||
		!strings.Contains(view, "HTTP: succeeded (200)") ||
		!strings.Contains(view, "TLS 1.3") {
		t.Fatalf("the completed report omitted its outcome: %s", view)
	}
}

func TestControlPaneInvalidStartPreservesPreviousReport(t *testing.T) {
	service := &controlPaneTestService{result: httpscheck.Result{
		HTTP: httpcheckSuccess(),
	}}
	model := NewControlPaneModel(service)
	model.urlInput.SetValue("https://example.test/")
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatal("valid URL was not accepted")
	}
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	previousReport := model.View().Content
	if !strings.Contains(previousReport, "HTTP: succeeded (200)") {
		t.Fatalf("valid request did not produce a report: %s", previousReport)
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '1', Mod: tea.ModAlt})
	model.urlInput.SetValue("http://example.test/")
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, command = pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || service.calls != 1 {
		t.Fatal("an invalid URL started a request")
	}
	view := model.View().Content
	if !strings.Contains(view, "Input error:") ||
		!strings.Contains(view, "URL must be an absolute HTTPS") {
		t.Fatalf("validation error was not shown in Configuration: %s", view)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	if view := model.View().Content; !strings.Contains(view, "HTTP: succeeded (200)") {
		t.Fatalf("invalid input destroyed the previous report: %s", view)
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '1', Mod: tea.ModAlt})
	model.urlInput.SetValue("https://new.example/")
	model, command = pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil || model.result != nil || !model.running {
		t.Fatal("a valid start did not clear the previous report")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	if view := model.View().Content; !strings.Contains(view, "No HTTPS test report yet") {
		t.Fatalf("valid start left the previous report visible: %s", view)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if service.calls != 2 || service.config.URL != "https://new.example/" {
		t.Fatalf("second request calls/config = %d/%+v", service.calls, service.config)
	}
	if view := model.View().Content; !strings.Contains(view, "HTTP: succeeded (200)") {
		t.Fatalf("new report did not become available: %s", view)
	}
}

func TestControlPaneAreaNavigationAndResizeDoNotCancelRun(t *testing.T) {
	service := &controlPaneTestService{result: httpscheck.Result{HTTP: httpcheckSuccess()}}
	model := NewControlPaneModel(service)
	model.width, model.height = 80, 25
	model.urlInput.SetValue("https://example.test/")
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil || !model.running {
		t.Fatal("explicit start did not enter the running state")
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	if !strings.Contains(model.View().Content, "Report") {
		t.Fatal("area navigation did not select Report during a run")
	}
	next, _ := model.Update(tea.WindowSizeMsg{Width: 79, Height: 24})
	model = next.(ControlPaneModel)
	if !strings.Contains(model.View().Content, "80 columns by 25 rows") || !model.running {
		t.Fatalf("small resize hid guidance or interrupted the active operation: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '1', Mod: tea.ModAlt})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	next, _ = model.Update(tea.KeyPressMsg{Code: 'x'})
	model = next.(ControlPaneModel)
	if model.urlInput.Value() != "https://example.test/" {
		t.Fatal("configuration remained editable while the HTTPS request was running")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	next, quit := model.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	model = next.(ControlPaneModel)
	if quit == nil || !model.running {
		t.Fatal("the pane was not quittable without cancelling its active request")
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
	model.urlInput.SetValue("https://example.test/")
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatal("valid URL was not accepted")
	}
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	if view := model.View().Content; !strings.Contains(view, "HTTPS test failed at TLS stage") ||
		!strings.Contains(view, "fixture handshake rejected") {
		t.Fatalf("failed HTTPS test report was not shown: %s", view)
	}
}

func TestControlPaneKeyboardNavigationKeepsHorizontalEditing(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	if !model.urlInput.Focused() {
		t.Fatal("URL input is not focused initially")
	}
	next, _ := model.Update(tea.PasteMsg{Content: "https://example.test/"})
	model = next.(ControlPaneModel)
	if model.urlInput.Value() != "https://example.test/" {
		t.Fatal("pasting a URL did not edit the focused input")
	}
	model.urlInput.SetValue("https://example.test/")
	model.urlInput.CursorEnd()
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyLeft})
	if position := model.urlInput.Position(); position != len("https://example.test/")-1 {
		t.Fatalf("Left key moved cursor to %d", position)
	}
	model, _ = pressControlPaneKey(t, model, 'x')
	if model.urlInput.Value() != "https://example.testx/" {
		t.Fatalf("Left did not remain available for text editing: %q", model.urlInput.Value())
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyDown)
	if model.focus != controlPaneStartFocus {
		t.Fatal("Down did not move focus to Start")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyUp)
	if model.focus != controlPaneURLFocus {
		t.Fatal("Up did not move focus to the URL field")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	if model.focus != controlPaneStartFocus {
		t.Fatal("Tab did not move focus to Start")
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
	model.urlInput.SetValue(fixture.URL + "/control-pane")
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatal("fixture URL did not start")
	}
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})

	view := model.View().Content
	if requests != 1 || !strings.Contains(view, "HTTP: succeeded (200)") {
		t.Fatalf("local HTTPS fixture was not reported successfully (requests=%d): %s", requests, view)
	}
	if result := model.result; result == nil || result.Verification.Status != httpscheck.StatusSucceeded {
		t.Fatalf("fixture trust verification did not succeed: %+v", result)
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
