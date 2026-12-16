package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestCertificateDetailsCanBeReachedInSmallTerminal(t *testing.T) {
	model := NewModel(&testService{})
	updated, _ := model.Update(tea.WindowSizeMsg{Width: 80, Height: 10})
	model = updated.(Model)
	result := httpscheck.Result{TLS: httpscheck.TLSResult{PeerCertificates: []httpscheck.CertificateInfo{{Subject: "CN=scroll-test"}}}}
	updated, _ = model.Update(resultMsg(result))
	model = updated.(Model)
	if lines := strings.Count(model.View().Content, "\n") + 1; lines > 10 {
		t.Fatalf("view has %d lines for a 10-line terminal", lines)
	}
	for range 50 {
		if strings.Contains(model.View().Content, "CN=scroll-test") {
			return
		}
		updated, _ = model.Update(tea.KeyPressMsg{Code: 'd', Mod: tea.ModCtrl})
		model = updated.(Model)
	}
	t.Fatal("could not scroll to certificate details")
}
