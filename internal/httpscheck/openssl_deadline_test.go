//go:build linux && cgo && openssl

package httpscheck_test

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestOpenSSLDiscoveryHonorsOverallDeadline(t *testing.T) {
	testOpenSSLDeadline(t, 250*time.Millisecond, 2*time.Second)
}

func TestOpenSSLDiscoveryHonorsAttemptDeadline(t *testing.T) {
	testOpenSSLDeadline(t, 8*time.Second, 7*time.Second)
}

func testOpenSSLDeadline(t *testing.T, maxDuration, upperBound time.Duration) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			var b [1]byte
			for {
				if _, err := conn.Read(b[:]); err != nil {
					return
				}
			}
		}
	}()
	start := time.Now()
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config:          httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: "https://" + listener.Addr().String()},
		DefaultVersions: true, MaxDuration: maxDuration,
	})
	if result.Attempted != 1 || len(result.Observations) != 1 ||
		result.Observations[0].Outcome != httpscheck.DiscoveryInconclusive ||
		!strings.Contains(result.Stopped, "deadline exceeded") || time.Since(start) > upperBound {
		t.Fatalf("deadline was not respected: %+v", result)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("deadline did not close the connection")
	}
}
