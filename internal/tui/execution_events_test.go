package tui

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/reinaldoborges/tls-test/internal/operation"
)

func TestExecutionShowsRequestedOperationAndEventHistory(t *testing.T) {
	model := NewControlPaneModel(&testService{})
	model.input.SetValue("https://example.test/path?token=secret")
	model = focusControlPaneStart(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	view := ansi.Strip(model.View().Content)
	for _, want := range []string{"HTTPS test", "Running", "Elapsed:", "Event log", "Started", "Follow latest"} {
		if !strings.Contains(view, want) {
			t.Errorf("execution missing %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, "secret") {
		t.Fatalf("execution exposed query value:\n%s", view)
	}
}

type eventDiscoveryService struct {
	testService
	config chan operation.DiscoveryRequest
}

func (s *eventDiscoveryService) Discover(ctx context.Context, config operation.DiscoveryRequest) operation.DiscoveryResult {
	s.config <- config
	<-ctx.Done()
	return operation.DiscoveryResult{Stopped: "cancelled", Observations: []operation.DiscoveryObservation{
		{FailureStage: operation.FailureTLS, Outcome: operation.DiscoveryInconclusive},
	}}
}

func TestExecutionDiscoveryEventsPauseResumeAndOverflow(t *testing.T) {
	service := &eventDiscoveryService{config: make(chan operation.DiscoveryRequest, 1)}
	model := NewControlPaneModelWithOperations(service, service)
	model.input.SetValue("https://example.test/")
	model.tlsInputs[7].SetValue("1.2")
	model = switchControlPaneOperation(t, model)
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	batch := command().(tea.BatchMsg)
	done := make(chan tea.Msg, 1)
	go func() { done <- batch[len(batch)-1]() }()
	var config operation.DiscoveryRequest
	select {
	case config = <-service.config:
	case <-time.After(5 * time.Second):
		t.Fatal("discovery did not start")
	}

	for i := 1; i <= 20; i++ {
		config.Progress(operation.DiscoveryProgress{Attempted: i, Completed: i, Planned: 2000})
	}
	next, _ := model.Update(spinner.TickMsg{})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyPgUp)
	before := ansi.Strip(model.View().Content)
	if !strings.Contains(before, "paused; 0 unread") {
		t.Fatalf("scroll did not pause: %s", before)
	}
	anchor := ""
	for _, line := range strings.Split(before, "\n") {
		if index := strings.Index(line, "Progress: "); index >= 0 {
			anchor = strings.Split(line[index:], ".")[0]
			break
		}
	}
	if anchor == "" {
		t.Fatal("no progress event visible")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyF4)
	config.Progress(operation.DiscoveryProgress{Attempted: 21, Completed: 21, Planned: 2000})
	next, _ = model.Update(spinner.TickMsg{})
	model = next.(ControlPaneModel)
	next, _ = model.Update(tea.WindowSizeMsg{Width: 100, Height: 25})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyF3)
	after := ansi.Strip(model.View().Content)
	if !strings.Contains(after, "paused; 1 unread") || !strings.Contains(after, anchor) {
		t.Fatalf("new progress moved the paused viewport: %s", after)
	}
	lines := strings.Split(ansi.Strip(model.visibleAreaContent(13, 88)), "\n")
	for row, line := range lines {
		if index := strings.Index(line, "[ Follow latest ]"); index >= 0 {
			next, _ = model.Update(tea.MouseClickMsg{X: 2 + index + 1, Y: 6 + row, Button: tea.MouseLeft})
			model = next.(ControlPaneModel)
			break
		}
	}
	view := ansi.Strip(model.View().Content)
	if !strings.Contains(view, "following") || !strings.Contains(view, "Progress: 21/2000") {
		t.Fatalf("follow latest did not restore tail: %s", view)
	}
	next, _ = model.Update(tea.MouseWheelMsg{X: 5, Y: 10, Button: tea.MouseWheelUp})
	model = next.(ControlPaneModel)
	if view = ansi.Strip(model.View().Content); !strings.Contains(view, "paused; 0 unread") {
		t.Fatalf("mouse wheel did not pause following: %s", view)
	}
	model, _ = pressControlPaneKey(t, model, 'f')
	for i := 22; i <= 1121; i++ {
		config.Progress(operation.DiscoveryProgress{Attempted: i, Completed: i, Planned: 2000})
	}
	next, _ = model.Update(spinner.TickMsg{})
	model = next.(ControlPaneModel)
	view = ansi.Strip(model.View().Content)
	if !strings.Contains(view, "122 discarded") || !strings.Contains(view, "Progress: 1121/2000") {
		t.Fatalf("rolling history did not retain the newest events: %s", view)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'x', Mod: tea.ModCtrl})
	select {
	case msg := <-done:
		next, _ = model.Update(msg)
		model = next.(ControlPaneModel)
	case <-time.After(5 * time.Second):
		t.Fatal("discovery did not stop")
	}
	if got := ansi.Strip(model.View().Content); !strings.Contains(got, "Discovery stopped") ||
		!strings.Contains(got, "Incomplete discovery") || !strings.Contains(got, "TLS-stage failures: 1") {
		t.Fatalf("partial discovery or individual failure missing: %s", got)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyF2)
	model = focusControlPaneStart(t, model)
	model, command = pressControlPaneKey(t, model, tea.KeyEnter)
	batch = command().(tea.BatchMsg)
	go func() { done <- batch[len(batch)-1]() }()
	select {
	case <-service.config:
	case <-time.After(5 * time.Second):
		t.Fatal("second discovery did not start")
	}
	config.Progress(operation.DiscoveryProgress{Attempted: 777, Completed: 777, Planned: 777})
	next, _ = model.Update(spinner.TickMsg{})
	model = next.(ControlPaneModel)
	if view := ansi.Strip(model.View().Content); strings.Contains(view, "777") {
		t.Fatalf("stale progress leaked into new run: %s", view)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'x', Mod: tea.ModCtrl})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("second discovery did not stop")
	}
}
func TestExecutionHTTPSOperationHistoryPrivacyAndNavigation(t *testing.T) {
	service := &blockingHTTPSService{
		started: make(chan struct{}), release: make(chan struct{}),
		result: operation.HTTPSResult{HTTP: operation.HTTPResponse{
			Status: operation.StatusSucceeded, StatusCode: http.StatusOK,
			Headers: http.Header{"X-Private": {"header-secret"}},
			Body:    []byte("body-secret"),
		}},
	}
	defer func() {
		select {
		case <-service.release:
		default:
			close(service.release)
		}
	}()
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/?token=query-secret")
	model.trust = trustUnverified
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	batch := command().(tea.BatchMsg)
	done := make(chan tea.Msg, 1)
	go func() { done <- batch[len(batch)-1]() }()
	select {
	case <-service.started:
	case <-time.After(5 * time.Second):
		t.Fatal("operation spy did not receive the request")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyUp)
	if view := ansi.Strip(model.View().Content); !strings.Contains(view, "paused; 0 unread") ||
		!strings.Contains(view, "Started HTTPS test") {
		t.Fatalf("could not inspect live fixture history: %s", view)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyF4)
	close(service.release)
	select {
	case msg := <-done:
		next, _ := model.Update(msg)
		model = next.(ControlPaneModel)
	case <-time.After(5 * time.Second):
		t.Fatal("operation spy did not return")
	}
	if !strings.Contains(ansi.Strip(model.View().Content), "* F4 Report") {
		t.Fatal("completion stole focus")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyF3)
	view := ansi.Strip(model.View().Content)
	if !strings.Contains(view, "paused; 1 unread") {
		t.Fatalf("operation completion did not preserve paused history: %s", view)
	}
	model, _ = pressControlPaneKey(t, model, 'f')
	view = ansi.Strip(model.View().Content)
	for _, want := range []string{"Started HTTPS test", "Ended: HTTPS test completed", "Report available"} {
		if !strings.Contains(view, want) {
			t.Errorf("missing %q: %s", want, view)
		}
	}
	for _, secret := range []string{"query-secret", "header-secret", "body-secret"} {
		if strings.Contains(view, secret) {
			t.Errorf("execution leaked %s: %s", secret, view)
		}
	}
}
func TestExecutionInvalidStartPreservesHistoryAndStaleResultIsIgnored(t *testing.T) {
	model := NewControlPaneModel(&testService{})
	model.input.SetValue("https://example.test/")
	model = focusControlPaneStart(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	oldID := model.activeRunID
	next, _ := model.Update(controlPaneResultMsg{runID: oldID, result: operation.HTTPSResult{
		Failure:  &operation.Failure{Stage: operation.FailureHTTP, Message: "query-secret"},
		Warnings: []string{"header-secret"},
	}})
	model = next.(ControlPaneModel)
	view := ansi.Strip(model.View().Content)
	if !strings.Contains(view, "Failure at HTTP stage") ||
		strings.Contains(view, "query-secret") || strings.Contains(view, "header-secret") {
		t.Fatalf("unsafe or missing failure details: %s", view)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyF2)
	model.input.SetValue("not a URL")
	model = focusControlPaneStart(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeyF3)
	if !strings.Contains(ansi.Strip(model.View().Content), "Failure at HTTP stage") {
		t.Fatal("invalid Start discarded prior history")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyF2)
	model.input.SetValue("https://example.test/new")
	model = focusControlPaneStart(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	next, _ = model.Update(controlPaneResultMsg{runID: oldID, result: operation.HTTPSResult{
		Failure: &operation.Failure{Stage: operation.FailureTLS},
	}})
	model = next.(ControlPaneModel)
	view = ansi.Strip(model.View().Content)
	if !model.running || strings.Contains(view, "Failure at") || !strings.Contains(view, "Started HTTPS test") {
		t.Fatalf("valid Start or stale result corrupted history: %s", view)
	}
}
