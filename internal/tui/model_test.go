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

type testService struct {
	calls  int
	url    string
	config operation.HTTPSRequest
}

type programTestService struct {
	calls chan string
}

func (s *programTestService) Run(_ context.Context, config operation.HTTPSRequest) operation.HTTPSResult {
	s.calls <- config.URL
	return operation.HTTPSResult{
		TLS:                     operation.TLSHandshake{Status: operation.StatusFailed},
		CertificateVerification: operation.Verification{Status: operation.StatusNotAttempted},
		HTTP:                    operation.HTTPResponse{Status: operation.StatusNotAttempted},
	}
}

func (s *testService) Run(_ context.Context, config operation.HTTPSRequest) operation.HTTPSResult {
	s.calls++
	s.url = config.URL
	s.config = config
	cert := operation.Certificate{
		Subject: "CN=endpoint.test",
		Issuer:  "CN=controlled test CA",
	}

	return operation.HTTPSResult{
		TLS: operation.TLSHandshake{
			Status:           operation.StatusSucceeded,
			Version:          "TLS 1.3",
			PeerCertificates: []operation.Certificate{cert},
			VerifiedChains:   [][]operation.Certificate{{cert}},
		},
		CertificateVerification: operation.Verification{Status: operation.StatusSucceeded},
		HTTP:                    operation.HTTPResponse{Status: operation.StatusSucceeded, StatusCode: 200},
	}
}

func TestTrustChoicesReachServiceAndWarnForOptOut(t *testing.T) {
	service := &testService{}
	model := NewModel(service)
	model.input.SetValue("https://127.0.0.1/")
	updated, _ := model.Update(tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl})
	model = updated.(Model)
	if !strings.Contains(model.View().Content, "system + custom") {
		t.Fatal("supplemental CA mode not shown")
	}
	updated, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	model = updated.(Model)
	model.hasEmbeddedCA = true
	model.embeddedCAPEM = persistenceTestCA(t)
	model.focused = 0
	updated, cmd := model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = updated.(Model)
	msg := cmd()
	if service.config.Trust != operation.TrustSystemAndCustom || len(service.config.AdditionalCAPEM) == 0 {
		t.Fatalf("supplemental CA configuration = %+v", service.config)
	}
	updated, _ = model.Update(msg)
	model = updated.(Model)
	updated, _ = model.Update(tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl})
	model = updated.(Model)
	updated, _ = model.Update(tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl})
	model = updated.(Model)
	if view := model.View().Content; !strings.Contains(view, "WARNING") || !strings.Contains(view, "unverified") {
		t.Fatalf("opt-out warning missing: %s", view)
	}
	updated, cmd = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = updated.(Model)
	_ = cmd()
	if service.config.Trust != operation.TrustUnverified {
		t.Fatal("opt-out was not sent to service")
	}
	if strings.Contains(model.View().Content, "WARNING") {
		t.Fatal("opt-out should reset after the test starts")
	}
}
func TestProgramRunsEnteredURLFromTerminalInput(t *testing.T) {
	input, inputWriter := io.Pipe()
	service := &programTestService{calls: make(chan string, 1)}
	program := tea.NewProgram(
		NewModel(service),
		tea.WithInput(input),
		tea.WithOutput(io.Discard),
		tea.WithoutRenderer(),
	)
	runDone := make(chan error, 1)
	go func() {
		_, err := program.Run()
		runDone <- err
	}()
	finished := false
	t.Cleanup(func() {
		_ = inputWriter.Close()
		if !finished {
			program.Kill()
			<-runDone
		}
	})

	if _, err := io.WriteString(inputWriter, "https://127.0.0.1/\r"); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-service.calls:
		if got != "https://127.0.0.1/" {
			t.Fatalf("service received URL %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("terminal input did not invoke the HTTPS service")
	}
	if _, err := io.WriteString(inputWriter, "\x03"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-runDone:
		finished = true
		if err != nil {
			t.Fatalf("terminal application failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("terminal application did not exit after Ctrl+C")
	}
}

func TestApplicationRunsOnlyAfterExplicitEnter(t *testing.T) {
	service := &testService{}
	model := NewModel(service)

	_ = model.Init()
	if service.calls != 0 {
		t.Fatal("application initialization called the test service")
	}
	if got := model.View().Content; !strings.Contains(got, "Enter to run") {
		t.Fatalf("initial view does not explain the explicit action: %q", got)
	}

	model.input.SetValue("https://127.0.0.1/")
	updated, cmd := model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = updated.(Model)
	if cmd == nil {
		t.Fatal("Enter should schedule a single HTTPS test")
	}
	if service.calls != 0 {
		t.Fatal("the service should run in the command, not during Update")
	}
	if _, duplicate := model.Update(tea.KeyPressMsg{Code: tea.KeyEnter}); duplicate != nil {
		t.Fatal("a pending test should not schedule a second HTTPS request")
	}
	msg := cmd()
	if service.calls != 1 || service.url != "https://127.0.0.1/" {
		t.Fatalf("service calls = %d, URL = %q", service.calls, service.url)
	}
	updated, _ = model.Update(msg)
	model = updated.(Model)
	if got := model.View().Content; !strings.Contains(got, "TLS 1.3") ||
		!strings.Contains(got, "HTTP: succeeded (200)") ||
		!strings.Contains(got, "Verified chains: 1") ||
		!strings.Contains(got, "Cipher suite: unavailable") ||
		!strings.Contains(got, "CN=endpoint.test") {
		t.Fatalf("test result was not shown in the terminal view: %q", got)
	}
}
