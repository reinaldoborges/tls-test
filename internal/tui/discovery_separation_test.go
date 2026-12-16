package tui

import (
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestHTTPSActionDoesNotStartDiscovery(t *testing.T) {
	service := &discoveryTestService{}
	model := NewModel(service)
	model.input.SetValue("https://example.test")
	model.tlsInputs[7].SetValue("1.2,1.3")
	_, cmd := model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("HTTPS action was not scheduled")
	}
	cmd()
	if service.calls != 1 || service.discoveryCalls != 0 {
		t.Fatalf("HTTPS calls=%d discovery calls=%d", service.calls, service.discoveryCalls)
	}
}
