package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestCustomOnlyChoiceAndMissingCAFile(t *testing.T) {
	service := &testService{}
	model := NewModel(service)
	for range 2 {
		updated, _ := model.Update(tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl})
		model = updated.(Model)
	}
	if !strings.Contains(model.View().Content, "custom CA only") {
		t.Fatal("custom-only choice not displayed")
	}
	model.input.SetValue("https://127.0.0.1/")
	updated, cmd := model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = updated.(Model)
	updated, _ = model.Update(cmd())
	model = updated.(Model)
	if service.calls != 0 || !strings.Contains(model.View().Content, "CA file path is required") {
		t.Fatalf("missing CA file must fail visibly before testing: %s", model.View().Content)
	}
	model.caInput.SetValue("../../README.md")
	_, cmd = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	_ = cmd()
	if !service.config.TrustOnlyCustomRoots || len(service.config.AdditionalCAPEM) == 0 {
		t.Fatalf("custom-only settings not passed to service: %+v", service.config)
	}
}

func TestUnverifiedOutcomeWarning(t *testing.T) {
	model := NewModel(&testService{})
	updated, _ := model.Update(resultMsg(httpscheck.Result{Verification: httpscheck.VerificationResult{Status: httpscheck.StatusUnverified}}))
	view := updated.(Model).View().Content
	if !strings.Contains(view, "Certificate verification: unverified") || !strings.Contains(view, "WARNING") {
		t.Fatalf("unverified result must remain visible: %s", view)
	}
}
