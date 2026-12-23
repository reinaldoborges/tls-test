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

func TestOpenSSLInvalidTrustFailsBeforeNetworking(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config httpscheck.Config
	}{
		{"missing custom roots", httpscheck.Config{CustomCARequested: true}},
		{"invalid custom roots", httpscheck.Config{AdditionalCAPEM: []byte("not PEM"), TrustOnlyCustomRoots: true}},
		{"conflicting trust", httpscheck.Config{SkipVerification: true, TrustOnlyCustomRoots: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			config := tc.config
			config.Backend, config.URL = httpscheck.BackendOpenSSL, "https://"+listener.Addr().String()
			result := httpscheck.NewService().Run(context.Background(), config)
			if result.Failure == nil || result.Failure.Stage != httpscheck.StageVerification || result.Verification.Reason == "" {
				t.Fatalf("HTTPS trust failure: %+v", result)
			}
			discovery := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{Config: config, DefaultVersions: true})
			if discovery.Attempted != 0 || !strings.Contains(discovery.Stopped, "local trust error") {
				t.Fatalf("discovery trust failure: %+v", discovery)
			}
			_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond))
			conn, err := listener.Accept()
			if err == nil {
				conn.Close()
				t.Fatal("invalid trust connected to peer")
			}
		})
	}
}
