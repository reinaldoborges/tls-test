package tui

import (
	"crypto/tls"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestReportSummaryShowsObservedConnection(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{result: httpscheck.Result{
		TLS:          httpscheck.TLSResult{Status: httpscheck.StatusSucceeded, Version: "TLS 1.3", CipherSuite: "fixture-suite"},
		Verification: httpscheck.VerificationResult{Status: httpscheck.StatusSucceeded},
		HTTP:         httpscheck.HTTPResult{Status: httpscheck.StatusSucceeded},
	}})
	model.input.SetValue("https://summary.example/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	view := model.View().Content
	for _, want := range []string{"Outcome:", "summary.example", "Backend: go", "Test type: HTTPS test", "TLS 1.3", "fixture-suite", "Verification: succeeded"} {
		if !strings.Contains(view, want) {
			t.Errorf("summary missing %q:\n%s", want, view)
		}

	}
}

func TestReportSearchFindsCollapsedDiscoveryAttemptAndSurvivesResize(t *testing.T) {
	service := &controlPaneDiscoveryService{discoveryResult: httpscheck.DiscoveryResult{
		Stopped: "attempt limit reached",
		Observations: []httpscheck.DiscoveryObservation{
			{Version: tls.VersionTLS12, Outcome: httpscheck.DiscoveryRejected, Detail: "first attempt"},
			{Version: tls.VersionTLS13, Outcome: httpscheck.DiscoveryInconclusive, Detail: "distinctive needle"},
		},
	}}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://discovery.example/")
	model.tlsInputs[7].SetValue("1.2,1.3")
	model = focusControlPaneOperation(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: ' '})
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: ' '})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ := model.Update(tea.PasteMsg{Content: "distinctive needle"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if view := model.View().Content; !strings.Contains(view, "distinctive needle") || !strings.Contains(view, "Attempt 2") {
		t.Fatalf("search did not reveal the matching attempt: %s", view)
	}

	next, _ = model.Update(tea.WindowSizeMsg{Width: 60, Height: 20})
	model = next.(ControlPaneModel)
	if !strings.Contains(model.View().Content, "80") {
		t.Fatalf("missing resize guidance: %s", model.View().Content)
	}
	next, _ = model.Update(tea.WindowSizeMsg{Width: 80, Height: 25})
	model = next.(ControlPaneModel)
	if view := model.View().Content; !strings.Contains(view, "distinctive needle") || !strings.Contains(view, "Attempt 2") {
		t.Fatalf("resize lost search position or results: %s", view)
	}
}

func TestReportSectionNavigationAndSearchFeedback(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{result: httpscheck.Result{
		HTTP: httpscheck.HTTPResult{Status: httpscheck.StatusSucceeded},
		TLS:  httpscheck.TLSResult{PeerCertificates: []httpscheck.CertificateInfo{{Subject: "CN=hidden.example"}}},
	}})
	model.input.SetValue("https://example.test/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	if !strings.Contains(model.View().Content, "› [-] Certificate / verification") {
		t.Fatalf("certificate section not selected: %s", model.View().Content)
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: ' '})
	if !strings.Contains(model.View().Content, "› [+] Certificate / verification") {
		t.Fatalf("certificate section not collapsed: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ := model.Update(tea.PasteMsg{Content: "not present"})
	model = next.(ControlPaneModel)
	if !strings.Contains(model.View().Content, "Search: not present") {
		t.Fatalf("search input is not visible: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !strings.Contains(model.View().Content, `No match for "not present"`) {
		t.Fatalf("missing search feedback: %s", model.View().Content)
	}
}

func TestReportSummaryIncludesOtherObservedParameters(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{result: httpscheck.Result{
		TLS: httpscheck.TLSResult{
			Status: httpscheck.StatusSucceeded, Version: "TLS 1.3", CipherSuite: "suite",
			NegotiatedGroup:    httpscheck.ObservedValue{Available: true, Value: "X25519"},
			HandshakeSignature: httpscheck.ObservedValue{Available: true, Value: "sig"},
			ALPN:               "h2",
		},
		Verification: httpscheck.VerificationResult{Status: httpscheck.StatusSucceeded},
	}})
	model.input.SetValue("https://example.test/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	view := model.View().Content
	for _, want := range []string{"X25519", "sig", "h2"} {
		if !strings.Contains(view, want) {
			t.Errorf("summary missing observed %q: %s", want, view)
		}
	}
}

func TestReportExportFocusIsVisibleAfterScrolling(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{result: httpscheck.Result{
		TLS: httpscheck.TLSResult{PeerCertificates: []httpscheck.CertificateInfo{{Subject: strings.Repeat("long ", 40)}}},
	}})
	model.input.SetValue("https://example.test/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	if !strings.Contains(model.View().Content, "› [ Export report ]") {
		t.Fatalf("focused export action is not visible: %s", model.View().Content)
	}
}
