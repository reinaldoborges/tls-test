package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/reinaldoborges/tls-test/internal/operation"
)

func TestConfigurationShowsEveryOfferModeAndFullSelectionSummary(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = controlPaneMinimumWidth, controlPaneMinimumHeight
	model.versionMode, model.versionSelections = "explicit", "1.2,1.3"
	model.cipherMode = "explicit"
	model.tlsInputs[2].SetValue("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
	model.tls13CipherSuiteMode = "explicit"
	model.tls13CipherSuites = "TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384"
	model.groupMode, model.groupSelections = "explicit", "X25519,CurveP256"
	model.signatureMode, model.signatureSelections = "explicit", "rsa_pss_rsae_sha256,ed25519"

	for _, test := range []struct {
		focus int
		label string
		value string
	}{
		{controlPaneMinimumFocus, "TLS versions:", "1.2,1.3"},
		{controlPaneCipherFocus, "Cipher suites ≤1.2:", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
		{controlPaneTLS13CipherFocus, "TLS 1.3 cipher suites:", "TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384"},
		{controlPaneGroupsFocus, "Key exchange groups:", "X25519,CurveP256"},
		{controlPaneSignatureFocus, "TLS signature schemes:", "rsa_pss_rsae_sha256,ed25519"},
	} {
		model.setFocus(test.focus)
		view := ansi.Strip(model.View().Content)
		normalized := strings.Join(strings.Fields(view), " ")
		expected := []string{test.label, "Unspecified", "[Explicit]"}
		for _, selection := range strings.Split(test.value, ",") {
			expected = append(expected, strings.TrimSpace(selection))
		}
		for _, expected := range expected {
			if !strings.Contains(normalized, expected) {
				t.Errorf("offer %q omitted %q: %s", test.label, expected, view)
			}
		}
	}
}

func TestOfferModeKeyboardChangesPreserveChoicesAndSnapshot(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://example.test/")
	model.versionMode, model.versionSelections, model.versionInitialized = "explicit", "1.2", true
	model.setFocus(controlPaneMinimumFocus)

	model, _ = pressControlPaneKey(t, model, tea.KeyLeft)
	if model.versionMode != "default" || model.versionSelections != "1.2" {
		t.Fatalf("switching to Unspecified discarded explicit choices: mode=%q selections=%q",
			model.versionMode, model.versionSelections)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	if model.versionMode != "explicit" || model.versionSelections != "1.2" {
		t.Fatalf("switching back to Explicit did not restore choices: mode=%q selections=%q",
			model.versionMode, model.versionSelections)
	}

	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command == nil {
		t.Fatalf("explicit offer did not reach Start: %s", model.validation)
	}
	model, _ = applyControlPaneCommand(t, model, command)
	if len(service.config.Offer.Versions) != 1 || service.config.Offer.Versions[0] != operation.TLS12 {
		t.Fatalf("execution snapshot did not use restored explicit choices: %v", service.config.Offer.Versions)
	}
}

func TestOfferModeEnterTogglesWithoutOpeningEditor(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.versionSelections = "1.2"
	model.setFocus(controlPaneMinimumFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if model.versionMode != "explicit" || model.selector != nil {
		t.Fatal("Enter did not switch the mode directly to Explicit")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeySpace)
	if model.versionMode != "default" || model.selector != nil || model.versionSelections == "" {
		t.Fatal("Space did not return to Unspecified while retaining the explicit selection")
	}
}

func TestOfferModeMouseControlsAreReachable(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = controlPaneMinimumWidth, controlPaneMinimumHeight
	model.versionMode, model.versionSelections, model.versionInitialized = "explicit", "1.2", true
	model.setFocus(controlPaneMinimumFocus)
	view := ansi.Strip(model.View().Content)
	if !strings.Contains(view, "Unspecified") {
		t.Fatalf("visible Unspecified mode control missing: %s", view)
	}
	// Click routing is exercised by the public Update path using the visible row.
	lines := strings.Split(ansi.Strip(model.visibleAreaContent(max(4, model.height-9), model.width-4)), "\n")
	row := -1
	for index, line := range lines {
		if strings.Contains(line, "TLS versions:") {
			row = index
			break
		}
	}
	if row < 0 {
		t.Fatalf("version offer row missing: %s", view)
	}
	line := lines[row]
	x := 2 + ansi.StringWidth(line[:strings.Index(line, "Unspecified")]) + 1
	y := 6 + row
	next, _ := model.Update(tea.MouseClickMsg{X: x, Y: y, Button: tea.MouseLeft})
	model = next.(ControlPaneModel)
	if model.versionMode != "default" || model.versionSelections != "1.2" {
		t.Fatalf("mouse mode change did not preserve selections: mode=%q selections=%q",
			model.versionMode, model.versionSelections)
	}
}
