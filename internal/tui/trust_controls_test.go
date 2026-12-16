package tui

import (
	"crypto/tls"
	"testing"

	tea "charm.land/bubbletea/v2"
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
	_, cmd := model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("test was not scheduled")
	}
	_ = cmd()
	if !service.config.TrustOnlyCustomRoots || len(service.config.AdditionalCAPEM) == 0 || service.config.TLS.MinVersion != tls.VersionTLS13 || service.config.TLS.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("trust and TLS choices were not preserved together: %+v", service.config)
	}
}
