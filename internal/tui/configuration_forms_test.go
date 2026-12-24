package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func normalizeFormText(text string) string {
	return strings.Join(strings.Fields(ansi.Strip(text)), " ")
}

func TestConfigurationPresentsSeparateBooleanPolicyControls(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 200, 60
	model.tlsInputs[3].SetValue("no")
	model.tlsInputs[4].SetValue("no")
	model.tlsInputs[6].SetValue("no")

	for _, control := range []struct {
		focus       int
		label       string
		description string
	}{
		{controlPaneLegacyFocus, "Allow legacy TLS 1.0/1.1:", "effective gate for legacy versions and insecure suites"},
		{controlPaneInsecureFocus, "Allow insecure cipher suites:", "stored separately"},
		{controlPaneHybridFocus, "Disable hybrid key exchange:", "retained when inactive"},
	} {
		model.setFocus(control.focus)
		view := normalizeFormText(model.View().Content)
		for _, expected := range []string{control.label, "[ ]", control.description} {
			if !strings.Contains(view, expected) {
				t.Errorf("policy control %q omitted %q: %s", control.label, expected, view)
			}
		}
		model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
		value := model.tlsInputs[control.focus-controlPaneMinimumFocus].Value()
		if value != "yes" {
			t.Errorf("activating %q stored %q, want yes", control.label, value)
		}
		if !strings.Contains(normalizeFormText(model.View().Content), "[x] "+control.label) {
			t.Errorf("enabled policy %q was not visibly checked", control.label)
		}
	}

	saved := model.inputSnapshot(operation.Offer{}).testConfig(nil)
	if saved.TLS.AllowLegacy != "yes" || saved.TLS.AllowInsecure != "yes" ||
		saved.TLS.DisableHybrid != "yes" {
		t.Fatalf("separate policy choices were not retained in the real configuration: %+v", saved.TLS)
	}
}

func TestConfigurationExplainsOperationAvailabilityTrustAndCAState(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 200, 60
	model.setFocus(controlPaneOperationFocus)
	content := normalizeFormText(model.configurationContent())
	for _, expected := range []string{
		"One HTTPS GET", "one connection only", "no backend is available",
		"Backend compatibility cannot currently be assessed", "No custom CA source",
	} {
		if !strings.Contains(content, expected) {
			t.Errorf("configuration omitted setting explanation %q: %s", expected, content)
		}
	}
	model.configOperation = testconfig.DiscoveryOperation
	content = normalizeFormText(model.configurationContent())
	if !strings.Contains(content, "plans bounded TLS offers") || !strings.Contains(content, "no backend is available") {
		t.Fatalf("discovery mode omitted its request behavior: %s", content)
	}

	model.setFocus(controlPaneTrustFocus)
	seen := map[string]bool{}
	for range trustModeCount {
		view := normalizeFormText(model.View().Content)
		for _, label := range []string{
			"system roots (verified)", "system + custom CA", "custom CA only", "unverified",
		} {
			seen[label] = seen[label] || strings.Contains(view, label)
		}
		model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	}
	for label, visible := range seen {
		if !visible {
			t.Errorf("trust choice %q was not reachable through the form", label)
		}
	}
}

func TestInvalidStartFocusesAndShowsTheFirstRelevantField(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.input.SetValue("http://not-https.example/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	if command != nil || model.focus != controlPaneURLFocus {
		t.Fatalf("invalid URL did not return focus to the field: command=%t focus=%d",
			command != nil, model.focus)
	}
	view := normalizeFormText(model.View().Content)
	if !strings.Contains(view, "Input error: URL must be an absolute HTTPS URL with a host") ||
		!strings.Contains(view, "› HTTPS URL:") {
		t.Fatalf("submission error or field focus was not visible: %s", view)
	}
}

func TestInvalidStartSeparatesErrorFromCAHelp(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 200, 60
	model.input.SetValue("http://not-https.example/")
	model = focusControlPaneStart(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)

	view := ansi.Strip(model.View().Content)
	if !strings.Contains(view, "Input error: URL must be an absolute HTTPS URL with a host") ||
		!strings.Contains(view, "No custom CA source or embedded material is selected") {
		t.Fatalf("input error or CA help missing: %s", view)
	}
	for _, line := range strings.Split(view, "\n") {
		if strings.Contains(line, "Input error:") && strings.Contains(line, "No custom CA source") {
			t.Fatalf("input error and CA help were not on separate lines: %s", view)
		}
	}
}

func TestConfigurationPathControlShowsItsPromptOnce(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 200, 60
	model.setFocus(controlPaneConfigPathFocus)

	view := normalizeFormText(model.View().Content)
	if count := strings.Count(view, "Configuration file:"); count != 1 {
		t.Fatalf("configuration path prompt appeared %d times: %s", count, view)
	}
}
