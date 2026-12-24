package tui

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestUnavailableStartDoesNotInvokeExecutorsOrReplaceReports(t *testing.T) {
	var handshakes, requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		handshakes.Add(1)
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()

	for _, op := range []testconfig.Operation{testconfig.HTTPSOperation, testconfig.DiscoveryOperation} {
		t.Run(string(op), func(t *testing.T) {
			spy := &controlPaneDiscoveryService{}
			model := NewControlPaneModelWithAvailability(spy, OperationAvailability{})
			model.input.SetValue(server.URL)
			model.configOperation = op
			model.tlsInputs[7].SetValue("1.2")
			priorHTTPS := &operation.HTTPSResult{HTTP: operation.HTTPResponse{StatusCode: http.StatusNoContent}}
			priorDiscovery := &operation.DiscoveryResult{Observations: []operation.DiscoveryObservation{
				{Outcome: operation.DiscoveryAccepted},
			}}
			model.result, model.discovery = priorHTTPS, priorDiscovery
			model = focusControlPaneStart(t, model)
			area := model.area
			priorReport := model.reportContent()
			next, command := pressControlPaneKey(t, model, tea.KeyEnter)
			model = next

			if command != nil || spy.calls != 0 || spy.discoveryCalls != 0 {
				t.Fatalf("unavailable Start invoked an executor: command=%t HTTPS=%d discovery=%d",
					command != nil, spy.calls, spy.discoveryCalls)
			}
			if model.result != priorHTTPS || model.discovery != priorDiscovery {
				t.Fatal("unavailable Start replaced an existing genuine report")
			}
			if model.area != area || model.running || !model.runStarted.IsZero() || len(model.events.entries) != 0 {
				t.Fatalf("unavailable Start changed execution state: area=%d running=%t started=%v events=%d",
					model.area, model.running, model.runStarted, len(model.events.entries))
			}
			if !strings.Contains(model.status, "No backend is available") {
				t.Fatalf("unavailable Start did not explain limitation: %q", model.status)
			}
			if got := strings.TrimSpace(model.executionContent()); !strings.Contains(got, "No backend is available") {
				t.Fatalf("empty Execution view omitted limitation: %s", got)
			}
			if view := model.reportContent(); view != priorReport {
				t.Fatalf("unavailable Start changed the genuine report:\nbefore: %s\nafter: %s", priorReport, view)
			}
			if handshakes.Load() != 0 || requests.Load() != 0 {
				t.Fatalf("unavailable Start contacted local TLS fixture: handshakes=%d requests=%d",
					handshakes.Load(), requests.Load())
			}
		})
	}
	empty := NewControlPaneModel(nil)
	empty.configOperation = testconfig.HTTPSOperation
	if !strings.Contains(empty.executionContent(), "No backend is available") ||
		!strings.Contains(empty.reportContent(), "No backend is available") {
		t.Fatal("empty Execution or Report view omitted backend unavailability")
	}
}
