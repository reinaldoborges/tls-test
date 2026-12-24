package tui

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/operation"
)

type captureTLSService struct{ calls chan operation.HTTPSRequest }

func (s *captureTLSService) Run(_ context.Context, config operation.HTTPSRequest) operation.HTTPSResult {
	s.calls <- config
	return operation.HTTPSResult{Warnings: []string{"Warning: legacy TLS"}}
}

func TestTerminalTLSControlsReachService(t *testing.T) {
	input, writer := io.Pipe()
	service := &captureTLSService{calls: make(chan operation.HTTPSRequest, 1)}
	model := NewModel(service)
	view := model.View().Content
	for _, text := range []string{"SSL", "TLS 1.0–1.2", "TLS 1.3", "insecure"} {
		if !strings.Contains(view, text) {
			t.Fatalf("controls do not explain %q: %s", text, view)
		}

	}
	program := tea.NewProgram(model, tea.WithInput(input), tea.WithOutput(io.Discard), tea.WithoutRenderer())
	done := make(chan error, 1)
	go func() { _, err := program.Run(); done <- err }()
	defer func() { writer.Close(); program.Kill(); <-done }()
	_, err := io.WriteString(writer, "https://127.0.0.1/\t1.0\t1.2\tTLS_RSA_WITH_RC4_128_SHA\tyes\tyes\r")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case config := <-service.calls:
		if len(config.Offer.Versions) != 3 || config.Offer.Versions[0] != operation.TLS10 ||
			config.Offer.Versions[1] != operation.TLS11 || config.Offer.Versions[2] != operation.TLS12 || !config.AllowLegacy ||
			!config.AllowInsecureCiphers || len(config.Offer.CipherSuites) != 1 ||
			config.Offer.CipherSuites[0] != operation.CipherSuite("TLS_RSA_WITH_RC4_128_SHA") {
			t.Fatalf("TLS controls lost: %+v", config)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("terminal controls did not reach service")
	}
}

func TestInvalidTLSInputDoesNotStartTestAndWarningsAreShown(t *testing.T) {
	service := &captureTLSService{calls: make(chan operation.HTTPSRequest, 1)}
	model := NewModel(service)
	model.tlsInputs[0].SetValue("SSL3")
	updated, cmd := model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = updated.(Model)
	if cmd != nil || model.result == nil || model.result.Failure == nil ||
		!strings.Contains(strings.ToLower(model.result.Failure.Message), "ssl") {
		t.Fatalf("invalid input should fail locally: %s", model.View().Content)
	}
	select {
	case <-service.calls:
		t.Fatal("invalid input reached service")
	default:
	}
	updated, _ = model.Update(resultMsg(operation.HTTPSResult{Warnings: []string{"Warning: legacy TLS"}}))
	if !strings.Contains(updated.(Model).View().Content, "Warning: legacy TLS") {
		t.Fatal("service warnings are not visible")
	}
}

func TestGroupControlsReachService(t *testing.T) {
	service := &captureTLSService{calls: make(chan operation.HTTPSRequest, 1)}
	model := NewModel(service)
	model.input.SetValue("https://example.test")
	model.tlsInputs[5].SetValue("X25519,MLKEM1024")
	model.tlsInputs[6].SetValue("yes")
	_, cmd := model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("group controls did not start test")
	}
	cmd()
	config := <-service.calls
	if !config.DisableHybrid || len(config.Offer.Groups) != 2 || config.Offer.Groups[0] != operation.Group("X25519") || config.Offer.Groups[1] != operation.Group("MLKEM1024") {
		t.Fatalf("group controls lost: %+v", config)
	}
}
