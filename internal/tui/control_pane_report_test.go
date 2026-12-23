package tui

import (
	"crypto/tls"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestControlPaneDoesNotOfferExportBeforeAReportExists(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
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
		discoveryResult: httpscheck.DiscoveryResult{
			Warnings: []string{"fixture warning"},
			Stopped:  "attempt limit reached; remaining combinations were not tested",
			Observations: []httpscheck.DiscoveryObservation{{
				Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256, Group: tls.X25519,
				Outcome:      httpscheck.DiscoveryAccepted,
				Verification: httpscheck.VerificationResult{Status: httpscheck.StatusSucceeded, Reason: "fixture verification detail"},
				Actual: httpscheck.TLSResult{
					Status: httpscheck.StatusSucceeded, Version: "TLS 1.3",
					VersionObservation: httpscheck.ObservedValue{State: httpscheck.ObservationNegotiated, Value: "TLS 1.3", Available: true},
					CipherSuite:        "TLS_AES_128_GCM_SHA256",
					CipherSuiteObservation: httpscheck.ObservedValue{
						State: httpscheck.ObservationNegotiated, Value: "TLS_AES_128_GCM_SHA256", Available: true,
					},
					CipherAlgorithm: httpscheck.ObservedValue{State: httpscheck.ObservationNegotiated, Value: "AES", Available: true},
					CipherKeyLength: httpscheck.ObservedValue{State: httpscheck.ObservationNegotiated, Value: "128 bits", Available: true},
					CipherMode:      httpscheck.ObservedValue{State: httpscheck.ObservationNegotiated, Value: "GCM (AEAD)", Available: true},
					SuiteHash:       httpscheck.ObservedValue{State: httpscheck.ObservationNegotiated, Value: "SHA-256 (TLS 1.3 HKDF and transcript)", Available: true},
					GroupDetails:    httpscheck.ObservedValue{State: httpscheck.ObservationNegotiated, Value: "X25519 (255-bit field)", Available: true},
					NegotiatedGroup: httpscheck.ObservedValue{Available: true, Value: "X25519"},
					ExchangeClass:   "classical", ExchangeComponents: []string{"X25519"},
					HandshakeSignature: httpscheck.ObservedValue{Available: true, Value: "rsa_pss_rsae_sha256"},
					ALPN:               "h2",
					ALPNObservation:    httpscheck.ObservedValue{State: httpscheck.ObservationNegotiated, Value: "h2", Available: true},
					Resumption:         httpscheck.ObservedValue{State: httpscheck.ObservationNegotiated, Value: "not resumed", Available: true},
					PeerCertificates: []httpscheck.CertificateInfo{{
						Subject: "CN=discovery.example", Issuer: "CN=fixture CA",
						DNSNames:  []string{"discovery.example"},
						NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
						NotAfter:  time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
						Signature: "ECDSA-SHA256", PublicKey: "ECDSA P-256",
					}},
					VerifiedChains: [][]httpscheck.CertificateInfo{{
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
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})

	view := model.View().Content
	for range 12 {
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'd', Mod: tea.ModCtrl})
		view += model.View().Content
	}
	for _, expected := range []string{
		"Outcome:", "Requested discovery TLS versions:", "fixture warning",
		"attempt limit reached", "accepted", "TLS_AES_128_GCM_SHA256",
		"rsa_pss_rsae_sha256", "discovery.example", "fixture CA",
		"X25519", "h2", "Session resumption: not resumed", "Backend: go", "rejection", "non-support",
		"Cipher algorithm: AES", "Cipher key length: 128 bits", "Cipher mode: GCM (AEAD)",
		"Suite hash: SHA-256", "Group details: X25519 (255-bit field)",
		"fixture verification detail", "issuer signature", "3072-bit", "SHA384-",
	} {
		if !strings.Contains(view, expected) {
			t.Errorf("discovery report omitted %q: %s", expected, view)
		}
	}
	sections := model.reportSections()
	if len(sections) < 2 || !strings.Contains(sections[1].body, "Suite hash: SHA-256 (TLS 1.3 HKDF and transcript)") {
		t.Fatalf("discovery attempt omitted suite hash role: %+v", sections)
	}
}

func TestControlPaneExportsHTTPSReportThroughFocusedAction(t *testing.T) {
	service := &controlPaneTestService{result: httpscheck.Result{
		TLS: httpscheck.TLSResult{
			Status: httpscheck.StatusSucceeded, Version: "TLS 1.3",
			CipherSuite:        "TLS_AES_128_GCM_SHA256",
			HandshakeSignature: httpscheck.ObservedValue{State: httpscheck.ObservationUnavailable, Reason: "fixture signature unavailable"},
			PeerCertificates:   []httpscheck.CertificateInfo{{Subject: "CN=export.example"}},
		},
		Verification: httpscheck.VerificationResult{Status: httpscheck.StatusSucceeded},
		HTTP: httpscheck.HTTPResult{
			Status: httpscheck.StatusSucceeded, StatusCode: http.StatusOK,
			Headers: http.Header{"X-Private": {"private-header-value"}},
			Body:    []byte("private response body"),
		},
	}}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://export.example/?token=private-query")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	if !strings.Contains(model.View().Content, "Outcome:") {
		t.Fatal("report did not start with the outcome summary")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: ' '})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ := model.Update(tea.PasteMsg{Content: "not present"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)

	model, command = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab})
	if command != nil {
		t.Fatal("focusing the export action unexpectedly started work")
	}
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
		t.Fatal(err)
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
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'q', Mod: tea.ModCtrl})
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
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'b', Mod: tea.ModCtrl})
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
		!strings.Contains(model.View().Content, "› [ Export report ]") {
		t.Fatal("export completion changed the selected area or left the export flow active")
	}
}

func TestHTTPSReportShowsQualifiedTLSValuesAndHTTPFailureStage(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.requestedConfig = httpscheck.Config{Backend: httpscheck.BackendGo}
	model.result = &httpscheck.Result{
		Backend: httpscheck.BackendGo,
		TLS: httpscheck.TLSResult{
			Status:  httpscheck.StatusSucceeded,
			Version: "TLS 1.3", VersionObservation: httpscheck.ObservedValue{
				State: httpscheck.ObservationNegotiated, Value: "TLS 1.3", Available: true,
			},
			CipherSuite: "TLS_AES_128_GCM_SHA256", CipherSuiteObservation: httpscheck.ObservedValue{
				State: httpscheck.ObservationNegotiated, Value: "TLS_AES_128_GCM_SHA256", Available: true,
			},
			CipherAlgorithm: httpscheck.ObservedValue{State: httpscheck.ObservationObserved, Value: "AES", Available: true},
			CipherKeyLength: httpscheck.ObservedValue{State: httpscheck.ObservationObserved, Value: "128 bits", Available: true},
			CipherMode:      httpscheck.ObservedValue{State: httpscheck.ObservationObserved, Value: "GCM (AEAD)", Available: true},
			SuiteHash:       httpscheck.ObservedValue{State: httpscheck.ObservationObserved, Value: "SHA-256 (TLS 1.3 HKDF and transcript)", Available: true},
			GroupDetails:    httpscheck.ObservedValue{State: httpscheck.ObservationUnavailable, Reason: "not exposed"},
			NegotiatedGroup: httpscheck.ObservedValue{
				State: httpscheck.ObservationNegotiated, Value: "X25519", Available: true,
			},
			HandshakeSignature: httpscheck.ObservedValue{
				State: httpscheck.ObservationUnavailable, Reason: "Go crypto/tls does not expose the peer handshake signature scheme",
			},
			ALPNObservation: httpscheck.ObservedValue{
				State: httpscheck.ObservationNegotiated, Value: "h2", Available: true,
			},
			Resumption: httpscheck.ObservedValue{
				State: httpscheck.ObservationNegotiated, Value: "not resumed", Available: true,
			},
		},
		Failure: &httpscheck.Failure{Stage: httpscheck.StageResponse},
	}
	var sections strings.Builder
	for _, section := range model.reportSections() {
		sections.WriteString(section.body)
	}
	for _, expected := range []string{
		"Selected backend: go", "TLS version: TLS 1.3", "TLS_AES_128_GCM_SHA256",
		"Key exchange group: X25519", "Go crypto/tls does not expose",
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
	model.result = &httpscheck.Result{TLS: httpscheck.TLSResult{
		NegotiatedGroup: httpscheck.ObservedValue{State: httpscheck.ObservationObserved, Value: "X25519MLKEM768", Available: true},
		ExchangeClass:   "hybrid", ExchangeComponents: []string{"X25519", "ML-KEM-768"},
	}}
	body := model.reportSections()[0].body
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
	model.result = &httpscheck.Result{TLS: httpscheck.TLSResult{
		CipherSuiteObservation: httpscheck.ObservedValue{State: httpscheck.ObservationNegotiated, Value: "TLS_RSA_WITH_AES_128_GCM_SHA256", Available: true},
		NegotiatedGroup:        httpscheck.ObservedValue{State: httpscheck.ObservationInapplicable, Reason: "RSA key exchange has no negotiated group"},
		ExchangeClass:          "RSA key exchange",
	}}
	body := model.reportSections()[0].body
	if !strings.Contains(body, "Key exchange classification: RSA key exchange") ||
		!strings.Contains(body, "Key exchange components: inapplicable (RSA key exchange has no negotiated group)") {
		t.Fatalf("RSA exchange details: %s", body)
	}
}

func TestControlPaneCanExportFailedHTTPSReport(t *testing.T) {
	service := &controlPaneTestService{result: httpscheck.Result{
		Failure: &httpscheck.Failure{Stage: httpscheck.StageConnection, Message: "fixture connection failure"},
	}}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://failure.example/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab})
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
	service := &controlPaneTestService{result: httpscheck.Result{HTTP: httpscheck.HTTPResult{Status: httpscheck.StatusSucceeded}}}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://overwrite.example/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab})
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
		discoveryResult: httpscheck.DiscoveryResult{
			Stopped: "context canceled",
			Observations: []httpscheck.DiscoveryObservation{{
				Version: tls.VersionTLS12, Outcome: httpscheck.DiscoveryAccepted,
				Detail: "fixture attempt detail",
				Actual: httpscheck.TLSResult{Version: "TLS 1.2",
					HandshakeSignature: httpscheck.ObservedValue{State: httpscheck.ObservationUnavailable, Reason: "signature unavailable"},
					PeerCertificates:   []httpscheck.CertificateInfo{{Subject: "CN=discovery-peer"}},
				},
			}},
			UnattemptedCombinations: []httpscheck.DiscoveryObservation{{Outcome: httpscheck.DiscoveryUnattempted, Detail: "remaining combination"}},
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
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '3', Mod: tea.ModAlt})
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: ' '})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ := model.Update(tea.PasteMsg{Content: "missing"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeyTab)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	path := filepath.Join(controlPaneReportTestDirectory(t), "partial.md")
	next, _ = model.Update(tea.PasteMsg{Content: path})
	model = next.(ControlPaneModel)
	next, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(ControlPaneModel)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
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
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'q', Mod: tea.ModCtrl})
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
