package tui

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/reinaldoborges/tls-test/internal/operation"
)

type blockingHTTPSService struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	result  operation.HTTPSResult
}

func (s *blockingHTTPSService) Run(ctx context.Context, _ operation.HTTPSRequest) operation.HTTPSResult {
	s.once.Do(func() { close(s.started) })
	select {
	case <-ctx.Done():
		return operation.HTTPSResult{Failure: &operation.Failure{
			Stage: operation.FailureTLS, Message: ctx.Err().Error(),
		}}
	case <-s.release:
		return s.result
	}
}

func TestControlPaneCancelsHTTPSAfterNavigatingAway(t *testing.T) {
	service := &blockingHTTPSService{started: make(chan struct{}), release: make(chan struct{})}
	defer close(service.release)
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatal("focused Start did not schedule an HTTPS test")
	}
	batch, ok := command().(tea.BatchMsg)
	if !ok || len(batch) < 2 {
		t.Fatal("HTTPS start did not schedule spinner and service commands")
	}
	done := make(chan tea.Msg, 1)
	go func() { done <- batch[len(batch)-1]() }()
	select {
	case <-service.started:
	case <-time.After(5 * time.Second):
		t.Fatal("HTTPS service did not start")
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'x', Mod: tea.ModCtrl})
	if !model.running || !strings.Contains(strings.ToLower(model.status), "cancelling") {
		t.Fatalf("Ctrl+X did not request cancellation while viewing Report: running=%t status=%q",
			model.running, model.status)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'x', Mod: tea.ModCtrl})
	if !model.running || !model.runCancelling {
		t.Fatal("repeated Ctrl+X changed the active cancellation state")
	}
	if !strings.Contains(ansi.Strip(model.View().Content), "Cancelling") {
		t.Fatalf("cancellation request was not visible: %s", model.View().Content)
	}

	select {
	case message := <-done:
		next, _ := model.Update(message)
		model = next.(ControlPaneModel)
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled HTTPS service did not return")
	}
	if model.running || model.result == nil || model.result.Failure == nil {
		t.Fatalf("terminal HTTPS result was not retained: running=%t result=%+v", model.running, model.result)
	}
	if model.area != controlPaneReport {
		t.Fatalf("completion stole focus from Report: area=%d", model.area)
	}
}

func TestControlPaneCompletionWinsCancellationRace(t *testing.T) {
	service := controlPaneServiceFunc(func(context.Context, operation.HTTPSRequest) operation.HTTPSResult {
		return operation.HTTPSResult{HTTP: httpcheckSuccess()}
	})
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	batch, ok := command().(tea.BatchMsg)
	if !ok || len(batch) < 2 {
		t.Fatal("HTTPS start did not schedule spinner and service commands")
	}
	completed := batch[len(batch)-1]()
	model, _ = pressControlPaneKey(t, model, tea.KeyF4)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'x', Mod: tea.ModCtrl})
	if !model.running || !strings.Contains(model.status, "Cancelling") {
		t.Fatal("cancellation did not retain the run lock while the result was pending")
	}
	next, _ := model.Update(completed)
	model = next.(ControlPaneModel)
	if model.running || model.area != controlPaneReport || model.result == nil ||
		model.result.Failure != nil || model.result.HTTP.StatusCode != http.StatusOK ||
		strings.Contains(strings.ToLower(model.status), "cancel") {
		t.Fatalf("completed result was replaced by cancellation: status=%q result=%+v", model.status, model.result)
	}
}

func TestControlPaneCancelActionIsVisibleAndClickable(t *testing.T) {
	service := &blockingHTTPSService{started: make(chan struct{}), release: make(chan struct{})}
	defer close(service.release)
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	batch := command().(tea.BatchMsg)
	done := make(chan tea.Msg, 1)
	go func() { done <- batch[len(batch)-1]() }()
	select {
	case <-service.started:
	case <-time.After(5 * time.Second):
		t.Fatal("HTTPS service did not start")
	}

	model.selectArea(controlPaneExecution)
	lines := strings.Split(ansi.Strip(model.visibleAreaContent(max(4, model.height-9), model.width-4)), "\n")
	row := -1
	for index, line := range lines {
		if strings.Contains(line, "Cancel operation") {
			row = index
			break
		}
	}
	if row < 0 {
		t.Fatalf("Execution omitted its active-run Cancel action: %s", ansi.Strip(model.View().Content))
	}
	x := 2 + ansi.StringWidth(lines[row][:strings.Index(lines[row], "Cancel operation")]) + 1
	next, _ := model.Update(tea.MouseClickMsg{X: x, Y: 6 + row, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	if !model.running || !model.runCancelling {
		t.Fatal("clicking Cancel did not request cancellation")
	}
	select {
	case message := <-done:
		next, _ = model.Update(message)
		model = next.(ControlPaneModel)
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled HTTPS service did not return")
	}
}

func TestControlPaneQuitConfirmationWaitsForActiveRun(t *testing.T) {
	service := &blockingHTTPSService{started: make(chan struct{}), release: make(chan struct{})}
	defer close(service.release)
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	batch := command().(tea.BatchMsg)
	done := make(chan tea.Msg, 1)
	go func() { done <- batch[len(batch)-1]() }()
	select {
	case <-service.started:
	case <-time.After(5 * time.Second):
		t.Fatal("HTTPS service did not start")
	}

	model, quit := pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	if quit != nil || !model.running || !model.quitConfirm ||
		!strings.Contains(ansi.Strip(model.View().Content), "Quit while an operation is active?") {
		t.Fatalf("active Ctrl+C did not ask for confirmation: cmd=%t running=%t view=%s",
			quit != nil, model.running, ansi.Strip(model.View().Content))
	}
	model, quit = pressControlPaneKey(t, model, tea.KeyEscape)
	if quit != nil || !model.running || model.runCancelling {
		t.Fatal("declining quit cancelled or exited the active operation")
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	model, quit = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'y'})
	if quit != nil || !model.running || !model.quitPending || !model.runCancelling ||
		!strings.Contains(ansi.Strip(model.View().Content), "Waiting for the active operation to return") {
		t.Fatalf("confirmed quit did not wait for cleanup: cmd=%t running=%t view=%s",
			quit != nil, model.running, ansi.Strip(model.View().Content))
	}
	model, quit = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	if quit != nil || !model.quitPending || model.quitConfirm {
		t.Fatal("repeated Ctrl+C duplicated the pending quit request")
	}
	select {
	case message := <-done:
		next, quit := model.Update(message)
		model = next.(ControlPaneModel)
		if quit == nil || model.running || model.result == nil || model.result.Failure == nil {
			t.Fatalf("quit did not wait for and retain the actual result: cmd=%t running=%t result=%+v",
				quit != nil, model.running, model.result)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not return the active operation")
	}
}

func TestControlPaneRejectsStaleAndDuplicateRunResults(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.input.SetValue("https://example.test/")
	model = focusControlPaneStart(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	firstRun := model.activeRunID
	result := operation.HTTPSResult{HTTP: operation.HTTPResponse{StatusCode: 200}}

	next, _ := model.Update(controlPaneResultMsg{runID: firstRun + 1, result: result})
	model = next.(ControlPaneModel)
	if !model.running || model.result != nil {
		t.Fatal("a result from an unknown run changed the active operation")
	}
	next, _ = model.Update(controlPaneResultMsg{runID: firstRun, result: result})
	model = next.(ControlPaneModel)
	if model.running || model.result == nil {
		t.Fatal("the matching result did not complete its run")
	}
	next, _ = model.start()
	model = next.(ControlPaneModel)
	secondRun := model.activeRunID
	if secondRun == firstRun {
		t.Fatal("run identifiers were reused")
	}
	next, _ = model.Update(controlPaneResultMsg{runID: firstRun, result: operation.HTTPSResult{
		Failure: &operation.Failure{Stage: operation.FailureTLS, Message: "stale"},
	}})
	model = next.(ControlPaneModel)
	if !model.running || model.result != nil || model.activeRunID != secondRun {
		t.Fatal("a duplicate result from a previous run replaced the current pending result")
	}
	model.cancelRun()
}
