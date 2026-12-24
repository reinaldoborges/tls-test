package tui

import (
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/operation"
)

func TestTrustAndTLSChoicesAreBothApplied(t *testing.T) {
	service := &testService{}
	model := NewModel(service)
	model.input.SetValue("https://127.0.0.1/")
	model.tlsInputs[0].SetValue("1.3")
	model.tlsInputs[1].SetValue("1.3")
	for range 2 {
		updated, _ := model.Update(tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl})
		model = updated.(Model)
	}
	model.caInput.SetValue("../../README.md")
	model.hasEmbeddedCA = true
	model.embeddedCAPEM = persistenceTestCA(t)
	_, cmd := model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("test was not scheduled")
	}
	_ = cmd()
	if service.config.Trust != operation.TrustCustomOnly || len(service.config.AdditionalCAPEM) == 0 ||
		len(service.config.Offer.Versions) != 1 || service.config.Offer.Versions[0] != operation.TLS13 {
		t.Fatalf("trust and TLS choices were not preserved together: %+v", service.config)
	}
}
