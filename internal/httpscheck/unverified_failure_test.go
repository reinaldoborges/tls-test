package httpscheck

import (
	"context"
	"net"
	"testing"
)

func TestFailedOptOutStillReportsUnverifiedPolicy(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	result := NewService().Run(context.Background(), Config{URL: "https://" + address, SkipVerification: true})
	if result.Failure == nil || result.Verification.Status != StatusUnverified {
		t.Fatalf("failed diagnostic must still disclose verification opt-out: %+v", result)
	}
}
