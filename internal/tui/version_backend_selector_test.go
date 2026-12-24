package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestOpenSSLDoesNotActivateExplicitVersionSelection(t *testing.T) {
	service := &controlPaneTestService{}
	model := NewControlPaneModel(service)
	model.backend = httpscheck.BackendOpenSSL
	model.setFocus(controlPaneVersionsEditFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, 'e')
	view := model.View().Content
	if !strings.Contains(view, "default offers only") || !strings.Contains(view, "Mode: default") ||
		!strings.Contains(view, "Selected: 0 / 4") || strings.Contains(view, "snapshot") || service.calls != 0 {
		t.Fatalf("unsupported explicit mode was activated: %s", view)
	}
}

func TestOpenSSLOfferControlsPreventNewExplicitSelections(t *testing.T) {
	for _, kind := range []string{"versions", "cipher", "tls13-cipher-suites", "groups", "signatures"} {
		t.Run(kind, func(t *testing.T) {
			model := NewControlPaneModel(&controlPaneTestService{})
			model.backend = httpscheck.BackendOpenSSL
			model.changeOfferMode(kind, "explicit")
			if model.offerMode(kind) != "default" {
				t.Fatalf("%s activated explicit mode", kind)
			}
		})
	}
}
