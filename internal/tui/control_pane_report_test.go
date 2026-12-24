package tui

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/reinaldoborges/tls-test/internal/operation"
)

func TestControlPaneDoesNotOfferExportBeforeAReportExists(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	view := model.View().Content
	if !strings.Contains(view, "No HTTPS test report yet") ||
		strings.Contains(view, "Export Markdown report") ||
		strings.Contains(view, "[ Export report ]") {
		t.Fatalf("report export was offered before a result existed: %s", view)
	}
}

func TestControlPaneDiscoveryReportIncludesCompleteObservations(t *testing.T) {
	service := &controlPaneDiscoveryService{
		discoveryResult: operation.DiscoveryResult{
			Warnings: []string{"fixture warning"},
			Stopped:  "attempt limit reached; remaining combinations were not tested",
			Observations: []operation.DiscoveryObservation{{
				Version: operation.TLS13, CipherSuite: operation.CipherSuite("TLS_AES_128_GCM_SHA256"), Group: operation.Group("X25519"),
				Outcome:      operation.DiscoveryAccepted,
				Verification: operation.Verification{Status: operation.StatusSucceeded, Reason: "fixture verification detail"},
				Actual: operation.TLSHandshake{
					Status: operation.StatusSucceeded, Version: "TLS 1.3",
					VersionObservation: operation.ObservedValue{State: operation.ObservationNegotiated, Value: "TLS 1.3", Available: true},
					CipherSuite:        "TLS_AES_128_GCM_SHA256",
					CipherSuiteObservation: operation.ObservedValue{
						State: operation.ObservationNegotiated, Value: "TLS_AES_128_GCM_SHA256", Available: true,
					},
					CipherAlgorithm: operation.ObservedValue{State: operation.ObservationNegotiated, Value: "AES", Available: true},
					CipherKeyLength: operation.ObservedValue{State: operation.ObservationNegotiated, Value: "128 bits", Available: true},
					CipherMode:      operation.ObservedValue{State: operation.ObservationNegotiated, Value: "GCM (AEAD)", Available: true},
					SuiteHash:       operation.ObservedValue{State: operation.ObservationNegotiated, Value: "SHA-256 (TLS 1.3 HKDF and transcript)", Available: true},
					GroupDetails:    operation.ObservedValue{State: operation.ObservationNegotiated, Value: "X25519 (255-bit field)", Available: true},
					NegotiatedGroup: operation.ObservedValue{Available: true, Value: "X25519"},
					ExchangeClass:   "classical", ExchangeComponents: []string{"X25519"},
					HandshakeSignature: operation.ObservedValue{Available: true, Value: "rsa_pss_rsae_sha256"},
					ALPN:               "h2",
					ALPNObservation:    operation.ObservedValue{State: operation.ObservationNegotiated, Value: "h2", Available: true},
					Resumption:         operation.ObservedValue{State: operation.ObservationNegotiated, Value: "not resumed", Available: true},
					PeerCertificates: []operation.Certificate{{
						Subject: "CN=discovery.example", Issuer: "CN=fixture CA",
						DNSNames:  []string{"discovery.example"},
						NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
						NotAfter:  time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
						Signature: "ECDSA-SHA256", PublicKey: "ECDSA P-256",
					}},
					VerifiedChains: [][]operation.Certificate{{
						{Subject: "CN=discovery.example"},
						{Subject: "CN=fixture CA", PublicKey: "RSA (3072-bit modulus)", Signature: "SHA384-RSA"},
					}},
				},
			}},
		},
	}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://discovery.example/")
	model.tlsInputs[7].SetValue("1.3")
	model = focusControlPaneOperation(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model = expandReportSection(t, model, "Outcome")
	model = expandReportSection(t, model, "Discovery")
	model = expandReportSection(t, model, "Attempt 1: accepted")
	model.reportScroll = 0

	view := model.View().Content
	for model.reportScroll < model.maximumReportScroll() {
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'd', Mod: tea.ModCtrl})
		view += model.View().Content
	}
	for _, expected := range []string{
		"Outcome:", "Requested discovery TLS versions:", "fixture warning",
		"attempt limit reached", "accepted", "TLS_AES_128_GCM_SHA256",
		"rsa_pss_rsae_sha256", "discovery.example", "fixture CA",
		"X25519", "h2", "Session resumption: not resumed", "rejection", "non-support",
		"Cipher algorithm: AES", "Cipher key length: 128 bits", "Cipher mode: GCM (AEAD)",
		"Suite hash: SHA-256", "Group details: X25519 (255-bit field)",
		"fixture verification detail", "issuer signature", "3072-bit", "SHA384-",
	} {
		if !strings.Contains(view, expected) {
			t.Errorf("discovery report omitted %q: %s", expected, view)
		}
	}
	sections := model.reportSections()
	if len(sections) < 3 || !strings.Contains(sections[2].body, "Suite hash: SHA-256 (TLS 1.3 HKDF and transcript)") {
		t.Fatalf("discovery attempt omitted suite hash role: %+v", sections)
	}
}

func TestControlPaneExportsHTTPSReportThroughFocusedAction(t *testing.T) {
	service := &controlPaneTestService{result: operation.HTTPSResult{
		TLS: operation.TLSHandshake{
			Status: operation.StatusSucceeded, Version: "TLS 1.3",
			CipherSuite:        "TLS_AES_128_GCM_SHA256",
			HandshakeSignature: operation.ObservedValue{State: operation.ObservationUnavailable, Reason: "fixture signature unavailable"},
			PeerCertificates:   []operation.Certificate{{Subject: "CN=export.example"}},
		},
		CertificateVerification: operation.Verification{Status: operation.StatusSucceeded},
		HTTP: operation.HTTPResponse{
			Status: operation.StatusSucceeded, StatusCode: http.StatusOK,
			Headers: http.Header{"X-Private": {"private-header-value"}},
			Body:    []byte("private response body"),
		},
	}}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://export.example/?token=private-query")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	if !strings.Contains(model.View().Content, "[+] Outcome") {
		t.Fatal("report did not start with the outcome summary")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: ' '})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ := model.Update(tea.PasteMsg{Content: "not present"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)

	model = focusReportExport(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	if !model.exporting || !strings.Contains(model.View().Content, "Export Markdown report") {
		t.Fatalf("focused report action did not open the guarded export workflow: %s", model.View().Content)
	}
	dir := controlPaneReportTestDirectory(t)
	path := filepath.Join(dir, "https-report.md")
	next, _ = model.Update(tea.PasteMsg{Content: path})
	model = next.(ControlPaneModel)
	next, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(ControlPaneModel)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v; export status: %s", err, model.exportMessage)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatalf("new report is not owner-only: %v, %v", info, err)
	}
	for _, private := range []string{"private-query", "private-header-value", "private response body"} {
		if strings.Contains(string(data), private) {
			t.Errorf("default export exposed %q: %s", private, data)
		}
	}
	for _, expected := range []string{"[query masked]", "[header value masked]", "contents omitted",
		"CN=export.example", "fixture signature unavailable", "TLS_AES_128_GCM_SHA256"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("safe export omitted %q: %s", expected, data)
		}
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeySpace)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	queryOptInPath := filepath.Join(dir, "query-opt-in.md")
	next, _ = model.Update(tea.PasteMsg{Content: queryOptInPath})
	model = next.(ControlPaneModel)
	next, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(ControlPaneModel)
	data, err = os.ReadFile(queryOptInPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "private-query") || strings.Contains(string(data), "private-header-value") {
		t.Fatalf("query opt-in was not independent of header masking: %s", data)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeySpace)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	headerOptInPath := filepath.Join(dir, "header-opt-in.md")
	next, _ = model.Update(tea.PasteMsg{Content: headerOptInPath})
	model = next.(ControlPaneModel)
	next, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(ControlPaneModel)
	data, err = os.ReadFile(headerOptInPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "private-header-value") || strings.Contains(string(data), "private-query") {
		t.Fatalf("header opt-in was not independent of query masking: %s", data)
	}
	if model.exporting || model.area != controlPaneReport ||
		!strings.Contains(model.View().Content, "› Export Markdown") {
		t.Fatal("export completion changed the selected area or left the export flow active")
	}
}

func TestHTTPSReportShowsQualifiedTLSValuesAndHTTPFailureStage(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.requestedConfig = operation.HTTPSRequest{}
	model.result = &operation.HTTPSResult{
		TLS: operation.TLSHandshake{
			Status:  operation.StatusSucceeded,
			Version: "TLS 1.3", VersionObservation: operation.ObservedValue{
				State: operation.ObservationNegotiated, Value: "TLS 1.3", Available: true,
			},
			CipherSuite: "TLS_AES_128_GCM_SHA256", CipherSuiteObservation: operation.ObservedValue{
				State: operation.ObservationNegotiated, Value: "TLS_AES_128_GCM_SHA256", Available: true,
			},
			CipherAlgorithm: operation.ObservedValue{State: operation.ObservationObserved, Value: "AES", Available: true},
			CipherKeyLength: operation.ObservedValue{State: operation.ObservationObserved, Value: "128 bits", Available: true},
			CipherMode:      operation.ObservedValue{State: operation.ObservationObserved, Value: "GCM (AEAD)", Available: true},
			SuiteHash:       operation.ObservedValue{State: operation.ObservationObserved, Value: "SHA-256 (TLS 1.3 HKDF and transcript)", Available: true},
			GroupDetails:    operation.ObservedValue{State: operation.ObservationUnavailable, Reason: "not exposed"},
			NegotiatedGroup: operation.ObservedValue{
				State: operation.ObservationNegotiated, Value: "X25519", Available: true,
			},
			HandshakeSignature: operation.ObservedValue{
				State: operation.ObservationUnavailable, Reason: "The operation did not expose the peer handshake signature scheme",
			},
			ALPNObservation: operation.ObservedValue{
				State: operation.ObservationNegotiated, Value: "h2", Available: true,
			},
			Resumption: operation.ObservedValue{
				State: operation.ObservationNegotiated, Value: "not resumed", Available: true,
			},
		},
		Failure: &operation.Failure{Stage: operation.FailureResponse},
	}
	var sections strings.Builder
	for _, section := range model.reportSections() {
		sections.WriteString(section.body)
	}
	for _, expected := range []string{
		"TLS version: TLS 1.3", "TLS_AES_128_GCM_SHA256",
		"Key exchange group: X25519", "The operation did not expose",
		"ALPN: h2", "Session resumption: not resumed", "Failure stage: response",
		"Cipher algorithm: observed, not confirmed negotiated: AES", "Cipher key length: observed, not confirmed negotiated: 128 bits",
		"Cipher mode: observed, not confirmed negotiated: GCM (AEAD)",
		"Suite hash: observed, not confirmed negotiated: SHA-256 (TLS 1.3 HKDF and transcript)",
		"Group details: unavailable (not exposed)",
	} {
		if !strings.Contains(sections.String(), expected) {
			t.Errorf("HTTPS report omitted %q: %s", expected, sections.String())
		}
	}
}

func TestHTTPSPartialGroupClassificationIsNotClaimedNegotiated(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &operation.HTTPSResult{TLS: operation.TLSHandshake{
		NegotiatedGroup: operation.ObservedValue{State: operation.ObservationObserved, Value: "X25519MLKEM768", Available: true},
		ExchangeClass:   "hybrid", ExchangeComponents: []string{"X25519", "ML-KEM-768"},
	}}
	body := model.reportSections()[1].body
	for _, want := range []string{
		"Key exchange classification: observed, not confirmed negotiated: hybrid",
		"Key exchange components: observed, not confirmed negotiated: X25519, ML-KEM-768",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q: %s", want, body)
		}
	}
}

func TestHTTPSRSAExchangeComponentsAreInapplicable(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &operation.HTTPSResult{TLS: operation.TLSHandshake{
		CipherSuiteObservation: operation.ObservedValue{State: operation.ObservationNegotiated, Value: "TLS_RSA_WITH_AES_128_GCM_SHA256", Available: true},
		NegotiatedGroup:        operation.ObservedValue{State: operation.ObservationInapplicable, Reason: "RSA key exchange has no negotiated group"},
		ExchangeClass:          "RSA key exchange",
	}}
	body := model.reportSections()[1].body
	if !strings.Contains(body, "Key exchange classification: RSA key exchange") ||
		!strings.Contains(body, "Key exchange components: inapplicable (RSA key exchange has no negotiated group)") {
		t.Fatalf("RSA exchange details: %s", body)
	}
}

func TestControlPaneCanExportFailedHTTPSReport(t *testing.T) {
	service := &controlPaneTestService{result: operation.HTTPSResult{
		Failure: &operation.Failure{Stage: operation.FailureConnection, Message: "fixture connection failure"},
	}}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://failure.example/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model = focusReportExport(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	path := filepath.Join(controlPaneReportTestDirectory(t), "failed.md")
	next, _ := model.Update(tea.PasteMsg{Content: path})
	model = next.(ControlPaneModel)
	next, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(ControlPaneModel)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "fixture connection failure") ||
		!strings.Contains(string(data), "HTTPS test failed at connection stage") {
		t.Fatalf("failed HTTPS result was not exported: %s", data)
	}
}

func TestControlPaneExportConfirmsOverwriteAndReportsFilesystemErrors(t *testing.T) {
	service := &controlPaneTestService{result: operation.HTTPSResult{HTTP: operation.HTTPResponse{Status: operation.StatusSucceeded}}}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://overwrite.example/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model = focusReportExport(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})

	dir := controlPaneReportTestDirectory(t)
	path := filepath.Join(dir, "existing.md")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	next, _ := model.Update(tea.PasteMsg{Content: path})
	model = next.(ControlPaneModel)
	next, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(ControlPaneModel)
	if !model.exportConfirm || !strings.Contains(model.View().Content, "Confirm overwrite") {
		t.Fatalf("existing destination was not guarded: %s", model.View().Content)
	}
	next, _ = model.Update(tea.KeyPressMsg{Code: 'n'})
	model = next.(ControlPaneModel)
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "original" {
		t.Fatalf("declining overwrite changed the existing file: %q, %v", data, err)
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	next, _ = model.Update(tea.PasteMsg{Content: path})
	model = next.(ControlPaneModel)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'y'})
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatalf("confirmed export did not restrict permissions: %v, %v", info, err)
	}
	data, err = os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "HTTPS test report") {
		t.Fatalf("confirmed overwrite did not export report: %q, %v", data, err)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	next, _ = model.Update(tea.PasteMsg{Content: filepath.Join(dir, "missing", "report.md")})
	model = next.(ControlPaneModel)
	next, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(ControlPaneModel)
	if !strings.Contains(model.View().Content, "Export failed:") {
		t.Fatalf("filesystem error was not made explicit: %s", model.View().Content)
	}
}

func TestControlPaneCanExportPartialDiscoveryReport(t *testing.T) {
	service := &controlPaneDiscoveryService{
		discoveryResult: operation.DiscoveryResult{
			Stopped: "context canceled",
			Observations: []operation.DiscoveryObservation{{
				Version: operation.TLS12, Outcome: operation.DiscoveryAccepted,
				Detail: "fixture attempt detail",
				Actual: operation.TLSHandshake{Version: "TLS 1.2",
					HandshakeSignature: operation.ObservedValue{State: operation.ObservationUnavailable, Reason: "signature unavailable"},
					PeerCertificates:   []operation.Certificate{{Subject: "CN=discovery-peer"}},
				},
			}},
			UnattemptedCombinations: []operation.DiscoveryObservation{{Outcome: operation.DiscoveryUnattempted, Detail: "remaining combination"}},
		},
	}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://partial.example/?token=cancelled-secret")
	model.tlsInputs[7].SetValue("1.2")
	model = focusControlPaneOperation(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: ' '})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ := model.Update(tea.PasteMsg{Content: "missing"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model = focusReportExport(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	path := filepath.Join(controlPaneReportTestDirectory(t), "partial.md")
	next, _ = model.Update(tea.PasteMsg{Content: path})
	model = next.(ControlPaneModel)
	next, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(ControlPaneModel)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v; export status: %s", err, model.exportMessage)
	}
	if !strings.Contains(string(data), "context canceled") ||
		!strings.Contains(string(data), "accepted") ||
		!strings.Contains(string(data), "fixture attempt detail") ||
		!strings.Contains(string(data), "signature unavailable") ||
		!strings.Contains(string(data), "CN=discovery-peer") ||
		!strings.Contains(string(data), "remaining combination") ||
		!strings.Contains(string(data), "[query masked]") ||
		strings.Contains(string(data), "cancelled-secret") {
		t.Fatalf("partial discovery observations were not exported: %s", data)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeySpace)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	unmaskedPath := filepath.Join(controlPaneReportTestDirectory(t), "partial-unmasked.md")
	next, _ = model.Update(tea.PasteMsg{Content: unmaskedPath})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	data, err = os.ReadFile(unmaskedPath)
	if err != nil || !strings.Contains(string(data), "cancelled-secret") ||
		!strings.Contains(string(data), "remaining combination") {
		t.Fatalf("discovery query opt-in lost evidence: %q, %v", data, err)
	}
}

func controlPaneReportTestDirectory(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

func TestExportControlsAreAccessibleAndCaptureNavigation(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &operation.HTTPSResult{}
	model, _ = pressControlPaneKey(t, model, tea.KeyF4)
	model = focusReportExport(t, model)
	if !strings.Contains(model.View().Content, "Export Markdown") {
		t.Fatal("report does not advertise Markdown export")
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	view := model.View().Content
	for _, want := range []string{"[ ] Include full URL queries", "[ ] Include response-header values", "Export", "Cancel"} {
		if !strings.Contains(view, want) {
			t.Errorf("missing export control %q: %s", want, view)
		}

	}
	model, _ = pressControlPaneKey(t, model, tea.KeyF2)
	if model.area != controlPaneReport {
		t.Fatal("tab shortcut escaped export")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeySpace)
	if !strings.Contains(model.View().Content, "[x] Include full URL queries") {
		t.Fatal("keyboard did not select query option")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
	if !strings.Contains(model.View().Content, "Export Markdown") || model.exporting {
		t.Fatal("Escape did not cancel and return to report")
	}
}

func TestExportPathUsesNativeCursorAndCapturesModalInput(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &operation.HTTPSResult{}
	model, _ = pressControlPaneKey(t, model, tea.KeyF4)
	model = focusReportExport(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	next, _ := model.Update(tea.PasteMsg{Content: "abc.md"})
	model = next.(ControlPaneModel)
	if model.View().Cursor == nil {
		t.Fatal("export path has no native cursor")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'b', Mod: tea.ModCtrl})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'X', Text: "X"})
	if model.exportInput.Value() != "abc.mXd" {
		t.Fatalf("Ctrl+B did not move the text cursor: %q", model.exportInput.Value())
	}
	next, _ = model.Update(tea.MouseClickMsg{X: 4, Y: 2, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	if model.area != controlPaneReport {
		t.Fatal("tab click passed through export modal")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	if model.View().Cursor != nil {
		t.Fatal("cursor remained visible outside path editing")
	}
	next, _ = model.Update(tea.WindowSizeMsg{Width: 60, Height: 20})
	model = next.(ControlPaneModel)
	next, _ = model.Update(tea.WindowSizeMsg{Width: 80, Height: 25})
	model = next.(ControlPaneModel)
	if !strings.Contains(model.View().Content, "Include full URL queries") {
		t.Fatal("resize lost export controls")
	}
}

func TestExportMouseOptionsAndCancellation(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &operation.HTTPSResult{}
	model, _ = pressControlPaneKey(t, model, tea.KeyF4)
	model = focusReportExport(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	lines := strings.Split(ansi.Strip(model.View().Content), "\n")
	row := findRenderedRow(t, lines, "[ ] Include response-header values")
	next, _ := model.Update(tea.MouseClickMsg{X: strings.Index(lines[row], "[ ]") + 1, Y: row, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	if !strings.Contains(model.View().Content, "[x] Include response-header values") {
		t.Fatal("click did not select header option")
	}

	row = findRenderedRow(t, strings.Split(ansi.Strip(model.View().Content), "\n"), "Cancel")
	lines = strings.Split(ansi.Strip(model.View().Content), "\n")
	cancelColumn := ansi.StringWidth(lines[row][:strings.Index(lines[row], "Cancel")])
	next, _ = model.Update(tea.MouseClickMsg{X: cancelColumn + 1, Y: row, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !strings.Contains(model.View().Content, "[ ] Include response-header values") {
		t.Fatal("sensitive option persisted after cancellation")
	}
}

func TestExportFailureShowsActionableFeedbackAtMinimumSize(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &operation.HTTPSResult{}
	model, _ = pressControlPaneKey(t, model, tea.KeyF4)
	model = focusReportExport(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	path := filepath.Join(controlPaneReportTestDirectory(t), strings.Repeat("long", 25), "report.md")
	next, _ := model.Update(tea.PasteMsg{Content: path})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	view := ansi.Strip(model.View().Content)
	if !strings.Contains(view, "Export failed:") || !strings.Contains(view, "no such file or directory") || !strings.Contains(view, "Export") {
		t.Fatalf("destination error or controls not visible: %s", view)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
	model = expandReportSection(t, model, "Outcome")
	if !strings.Contains(model.View().Content, "Outcome:") {
		t.Fatal("failure lost the report")
	}
}

func TestExportHTTPSReportWithBothPrivacyChoices(t *testing.T) {
	service := &controlPaneTestService{result: operation.HTTPSResult{
		TLS:                     operation.TLSHandshake{Status: operation.StatusSucceeded, Version: "TLS 1.3"},
		CertificateVerification: operation.Verification{Status: operation.StatusUnverified},
		HTTP: operation.HTTPResponse{
			Status: operation.StatusSucceeded, StatusCode: http.StatusOK,
			Headers: http.Header{"X-Private": {"fixture-header-secret"}},
			Body:    []byte("fixture-body-secret"),
		},
	}}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/?token=fixture-query-secret")
	model.trust = trustUnverified
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyF2)
	for model.focus != controlPaneURLFocus {
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'a', Mod: tea.ModCtrl})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'k', Mod: tea.ModCtrl})
	next, _ := model.Update(tea.PasteMsg{Content: "https://changed.example/"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyF4)
	model = focusReportExport(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	path := filepath.Join(controlPaneReportTestDirectory(t), "fixture-report.md")
	next, _ = model.Update(tea.PasteMsg{Content: path})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeySpace)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeySpace)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"fixture-query-secret", "fixture-header-secret", "contents omitted", "HTTPS test completed", "UNVERIFIED"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("real report missing %q", want)
		}
	}
	if strings.Contains(string(data), "fixture-body-secret") || strings.Contains(string(data), "\x1b") ||
		strings.Contains(string(data), "changed.example") {
		t.Fatal("export included response body or terminal decoration")
	}
	if !strings.Contains(model.View().Content, "Report exported to") || !strings.Contains(model.exportMessage, path) {
		t.Fatalf("success did not identify destination: %s", model.View().Content)
	}
}

func TestExportMousePlacesCursorInScrolledPath(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &operation.HTTPSResult{}
	model, _ = pressControlPaneKey(t, model, tea.KeyF4)
	model = focusReportExport(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	path := strings.Repeat("a", 70) + "xyz.md"
	next, _ := model.Update(tea.PasteMsg{Content: path})
	model = next.(ControlPaneModel)
	lines := strings.Split(ansi.Strip(model.View().Content), "\n")
	row := findRenderedRow(t, lines, "xyz.md")
	x := ansi.StringWidth(lines[row][:strings.Index(lines[row], "xyz.md")]) + 1
	next, _ = model.Update(tea.MouseClickMsg{X: x, Y: row, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'X', Text: "X"})
	if model.exportInput.Value() != strings.Repeat("a", 70)+"xXyz.md" {
		t.Fatalf("mouse cursor ignored horizontal scroll: %q", model.exportInput.Value())
	}
}

func TestExportOverwriteConfirmationCapturesPasteAndEscape(t *testing.T) {
	path := filepath.Join(controlPaneReportTestDirectory(t), "existing.md")
	if err := os.WriteFile(path, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &operation.HTTPSResult{}
	model, _ = pressControlPaneKey(t, model, tea.KeyF4)
	model = focusReportExport(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	next, _ := model.Update(tea.PasteMsg{Content: path})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !strings.Contains(ansi.Strip(model.View().Content), "› Cancel") {
		t.Fatal("overwrite confirmation did not focus the safe choice")
	}
	next, _ = model.Update(tea.PasteMsg{Content: ".unexpected"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyF2)
	if model.exportInput.Value() != path || model.area != controlPaneReport {
		t.Fatal("confirmation failed to capture input")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEscape)
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "unchanged" || model.exporting {
		t.Fatalf("cancel changed existing file: %q, %v", data, err)
	}
}
