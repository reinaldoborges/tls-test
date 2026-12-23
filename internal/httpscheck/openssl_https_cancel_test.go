//go:build linux && cgo && openssl

package httpscheck_test

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestOpenSSLHTTPSHandshakeCancellation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ready := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var b [1]byte
		if _, err := conn.Read(b[:]); err == nil {
			close(ready)
		}
		_, _ = io.Copy(io.Discard, conn)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan httpscheck.Result, 1)
	go func() {
		done <- httpscheck.NewService().Run(ctx, httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: "https://" + listener.Addr().String()})
	}()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("target did not receive a handshake")
	}
	cancel()
	select {
	case result := <-done:
		if result.Backend != httpscheck.BackendOpenSSL || result.Failure == nil || result.Failure.Stage != httpscheck.StageTLS ||
			!strings.Contains(result.Failure.Message, "canceled") || result.HTTP.Status != httpscheck.StatusNotAttempted {
			t.Fatalf("cancelled handshake: %+v failure=%+v", result, result.Failure)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handshake cancellation did not return")
	}
}
