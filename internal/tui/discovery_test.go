package tui

import (
	"context"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/operation"
)

type discoveryTestService struct {
	testService
	discoveryCalls int
	config         operation.DiscoveryRequest
	progressReady  chan struct{}
}

func (s *discoveryTestService) Discover(ctx context.Context, config operation.DiscoveryRequest) operation.DiscoveryResult {
	s.discoveryCalls++
	s.config = config
	if s.progressReady != nil {
		config.Progress(operation.DiscoveryProgress{Attempted: 1, Completed: 1, Planned: 3})
		close(s.progressReady)
	}
	<-ctx.Done()
	return operation.DiscoveryResult{Stopped: "cancelled", Observations: []operation.DiscoveryObservation{{Version: operation.TLS12, Outcome: operation.DiscoveryAccepted}}}
}

func TestControlPaneShowsDiscoveryProgress(t *testing.T) {
	service := &discoveryTestService{progressReady: make(chan struct{})}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test")
	model.tlsInputs[7].SetValue("1.2")
	model = switchControlPaneOperation(t, model)
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	batch := command().(tea.BatchMsg)
	done := make(chan tea.Msg, 1)
	go func() { done <- batch[len(batch)-1]() }()
	<-service.progressReady
	view := model.View().Content
	if !strings.Contains(view, "1/3 combinations") || !strings.Contains(view, "1 handshakes") {
		t.Errorf("missing running discovery progress: %s", view)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'x', Mod: tea.ModCtrl})
	<-done
}

func TestDiscoveryIsSeparateAndCancellable(t *testing.T) {
	service := &discoveryTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test")
	model.tlsInputs[7].SetValue("1.2")
	model = switchControlPaneOperation(t, model)
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	batch, ok := command().(tea.BatchMsg)
	if !ok || len(batch) < 2 || service.discoveryCalls != 0 || service.calls != 0 {
		t.Fatal("focused Start did not schedule discovery")
	}
	done := make(chan tea.Msg, 1)
	go func() { done <- batch[len(batch)-1]() }()
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'x', Mod: tea.ModCtrl})
	next, _ := model.Update(<-done)
	model = next.(ControlPaneModel)
	if service.discoveryCalls != 1 || service.calls != 0 || len(service.config.Offers) != 1 ||
		len(service.config.Offers[0].Versions) != 1 || service.config.Offers[0].Versions[0] != operation.TLS12 {
		t.Fatalf("unexpected discovery config: %+v", service.config)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	view := ""
	for range 10 {
		view += model.View().Content
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'd', Mod: tea.ModCtrl})
	}
	if !strings.Contains(view, "accepted") || !strings.Contains(view, "cancelled") {
		t.Fatalf("partial results missing: %s", view)
	}
}

func TestParseDiscoveryVersionsPreservesTUIDiagnostics(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{input: " \t ", want: "select discovery versions explicitly"},
		{input: "1.2,  invalid ", want: `invalid discovery version "  invalid "`},
		{input: "1.2, 1.2 ", want: `duplicate discovery version " 1.2 "`},
	}

	for _, test := range tests {
		_, err := parseDiscoveryVersions(test.input)
		if err == nil || err.Error() != test.want {
			t.Errorf("parseDiscoveryVersions(%q) error = %v, want %q", test.input, err, test.want)
		}
	}
}
