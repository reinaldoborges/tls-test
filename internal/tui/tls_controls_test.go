package tui

import (
	"context"
	"crypto/tls"
	"io"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

type captureTLSService struct{ calls chan httpscheck.Config }

func (s *captureTLSService) Run(_ context.Context, config httpscheck.Config) httpscheck.Result {
	s.calls <- config
	return httpscheck.Result{Warnings: []string{"Warning: legacy TLS"}}
}

func TestTerminalTLSControlsReachService(t *testing.T) {
	input, writer := io.Pipe()
	service := &captureTLSService{calls: make(chan httpscheck.Config, 1)}
	model := NewModel(service)
	view := model.View().Content
	for _, text := range []string{"SSL", "intermediate", "TLS 1.3", "insecure"} {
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
		if config.TLS.MinVersion != tls.VersionTLS10 || config.TLS.MaxVersion != tls.VersionTLS12 ||
			!config.TLS.AllowLegacy || !config.TLS.AllowInsecureCiphers ||
			len(config.TLS.CipherSuites) != 1 || config.TLS.CipherSuites[0] != tls.TLS_RSA_WITH_RC4_128_SHA {
			t.Fatalf("TLS controls lost: %+v", config.TLS)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("terminal controls did not reach service")
	}
}

func TestInvalidTLSInputDoesNotStartTestAndWarningsAreShown(t *testing.T) {
	service := &captureTLSService{calls: make(chan httpscheck.Config, 1)}
	model := NewModel(service)
	model.tlsInputs[0].SetValue("SSL3")
	updated, cmd := model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = updated.(Model)
	if cmd != nil || !strings.Contains(model.View().Content, "SSL is unsupported") {
		t.Fatalf("invalid input should fail locally: %s", model.View().Content)
	}
	select {
	case <-service.calls:
		t.Fatal("invalid input reached service")
	default:
	}
	updated, _ = model.Update(resultMsg(httpscheck.Result{Warnings: []string{"Warning: legacy TLS"}}))
	if !strings.Contains(updated.(Model).View().Content, "Warning: legacy TLS") {
		t.Fatal("service warnings are not visible")
	}
}

func TestGroupControlsReachService(t *testing.T) {
	service := &captureTLSService{calls: make(chan httpscheck.Config, 1)}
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
	if !config.TLS.DisableHybrid || len(config.TLS.Groups) != 2 || config.TLS.Groups[0] != tls.X25519 || config.TLS.Groups[1] != tls.MLKEM1024 {
		t.Fatalf("group controls lost: %+v", config.TLS)
	}
}
