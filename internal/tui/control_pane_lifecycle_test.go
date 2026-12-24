package tui

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

type blockingHTTPSService struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *blockingHTTPSService) Run(ctx context.Context, _ httpscheck.Config) httpscheck.Result {
	s.once.Do(func() { close(s.started) })
	select {
	case <-ctx.Done():
		return httpscheck.Result{Failure: &httpscheck.Failure{
			Stage: httpscheck.StageTLS, Message: ctx.Err().Error(),
		}}
	case <-s.release:
		return httpscheck.Result{}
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
	service := controlPaneServiceFunc(func(context.Context, httpscheck.Config) httpscheck.Result {
		return httpscheck.Result{HTTP: httpcheckSuccess()}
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

func TestControlPaneCancellationReachesLocalHTTPSService(t *testing.T) {
	requestStarted := make(chan struct{})
	requestCancelled := make(chan struct{})
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		close(requestStarted)
		<-request.Context().Done()
		close(requestCancelled)
	}))
	defer fixture.Close()

	model := NewControlPaneModel(httpscheck.NewService())
	model.input.SetValue(fixture.URL)
	model.trust = trustUnverified
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	batch, ok := command().(tea.BatchMsg)
	if !ok || len(batch) < 2 {
		t.Fatal("HTTPS start did not schedule spinner and service commands")
	}
	done := make(chan tea.Msg, 1)
	go func() { done <- batch[len(batch)-1]() }()
	select {
	case <-requestStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("local HTTPS fixture did not receive the request")
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'x', Mod: tea.ModCtrl})
	select {
	case <-requestCancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("Ctrl+X did not cancel the HTTP request context")
	}
	select {
	case message := <-done:
		next, _ := model.Update(message)
		model = next.(ControlPaneModel)
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled HTTPS service did not return its actual result")
	}
	if model.running || model.result == nil || model.result.Failure == nil {
		t.Fatalf("cancellation did not retain the service result: running=%t result=%+v", model.running, model.result)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyF4)
	model = focusReportExport(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	path := filepath.Join(t.TempDir(), "cancelled.md")
	next, _ := model.Update(tea.PasteMsg{Content: path})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "context canceled") || !strings.Contains(string(data), "UNVERIFIED") {
		t.Fatalf("actual cancelled outcome not exported: %q, %v", data, err)
	}
}

func TestControlPaneCancellationReachesLocalDiscoveryService(t *testing.T) {
	secondHandshake := make(chan struct{})
	releaseHandshake := make(chan struct{})
	var handshakes atomic.Int32
	fixture := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	fixture.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if handshakes.Add(1) == 2 {
			close(secondHandshake)
			<-releaseHandshake
		}
		return nil, nil
	}}
	fixture.StartTLS()
	defer fixture.Close()
	defer close(releaseHandshake)

	model := NewControlPaneModel(httpscheck.NewService())
	model.input.SetValue(fixture.URL + "/?token=fixture-secret")
	model.trust = trustUnverified
	model.tlsInputs[7].SetValue("1.2,1.3")
	model = switchControlPaneOperation(t, model)
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("Start did not schedule discovery: %s", model.View().Content)
	}
	batch, ok := command().(tea.BatchMsg)
	if !ok || len(batch) < 2 {
		t.Fatal("discovery start did not schedule spinner and service commands")
	}
	done := make(chan tea.Msg, 1)
	go func() { done <- batch[len(batch)-1]() }()
	select {
	case <-secondHandshake:
	case <-time.After(5 * time.Second):
		t.Fatal("discovery did not reach its second handshake")
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'x', Mod: tea.ModCtrl})
	select {
	case message := <-done:
		next, _ := model.Update(message)
		model = next.(ControlPaneModel)
	case <-time.After(5 * time.Second):
		t.Fatal("Ctrl+X did not cancel the real discovery service")
	}
	if model.running || model.discovery == nil || !strings.Contains(model.discovery.Stopped, "cancel") ||
		len(model.discovery.Observations) == 0 || model.discovery.Observations[0].Outcome != httpscheck.DiscoveryAccepted {
		t.Fatalf("cancellation did not retain the completed discovery observation: running=%t result=%+v",
			model.running, model.discovery)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyF4)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ := model.Update(tea.PasteMsg{Content: "accepted"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if view := ansi.Strip(model.View().Content); !strings.Contains(view, "Match 1/") {
		t.Fatalf("search did not find the actual partial result: %s", view)
	}
	model = focusReportExport(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	path := filepath.Join(controlPaneTestDirectory(t), "partial-discovery.md")
	next, _ = model.Update(tea.PasteMsg{Content: path})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "context canceled") ||
		!strings.Contains(string(data), "accepted") ||
		!strings.Contains(string(data), "[query masked]") ||
		strings.Contains(string(data), "fixture-secret") {
		t.Fatalf("actual partial discovery report was not exported privately: %q, %v", data, err)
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
	result := httpscheck.Result{HTTP: httpscheck.HTTPResult{StatusCode: 200}}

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
	next, _ = model.Update(controlPaneResultMsg{runID: firstRun, result: httpscheck.Result{
		Failure: &httpscheck.Failure{Stage: httpscheck.StageTLS, Message: "stale"},
	}})
	model = next.(ControlPaneModel)
	if !model.running || model.result != nil || model.activeRunID != secondRun {
		t.Fatal("a duplicate result from a previous run replaced the current pending result")
	}
	model.cancelRun()
}
