package operation

import (
	"context"
	"net/http"
	"reflect"
	"testing"
)

func TestHTTPSOperationFuncForwardsContextRequestAndResult(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := HTTPSRequest{
		URL:             "https://example.test/path",
		Trust:           TrustSystemAndCustom,
		AdditionalCAPEM: []byte("certificate input"),
		Offer: Offer{
			Versions:     []TLSVersion{TLS12, TLS13},
			Groups:       []Group{"x25519"},
			CipherSuites: []CipherSuite{"TLS_AES_128_GCM_SHA256"},
		},
	}
	want := HTTPSResult{
		TLSObservations: []Observation{{Parameter: "version", Value: "TLS 1.3", State: ObservationNegotiated}},
		HTTP: HTTPResponse{
			StatusCode: http.StatusNotFound,
			Headers:    http.Header{"Content-Type": []string{"text/plain"}},
			Body:       []byte("not found"),
		},
	}
	called := false
	operation := HTTPSOperationFunc(func(gotContext context.Context, gotRequest HTTPSRequest) HTTPSResult {
		called = true
		if gotContext != ctx {
			t.Error("operation did not receive the original context")
		}
		if err := gotContext.Err(); err != context.Canceled {
			t.Errorf("context error = %v, want canceled context", err)
		}
		if !reflect.DeepEqual(gotRequest, request) {
			t.Errorf("request = %#v, want %#v", gotRequest, request)
		}
		return want
	})

	got := operation.Run(ctx, request)
	if !called {
		t.Fatal("operation function was not called")
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("result = %#v, want %#v", got, want)
	}
}

func TestDiscoveryOperationFuncForwardsContextRequestAndResult(t *testing.T) {
	ctx := context.Background()
	request := DiscoveryRequest{
		HTTPS: HTTPSRequest{
			URL:   "https://example.test/",
			Trust: TrustUnverified,
			Offer: Offer{Versions: []TLSVersion{TLS13}},
		},
		Offers: []Offer{{Versions: []TLSVersion{TLS13}, Groups: []Group{"x25519"}}},
	}
	want := DiscoveryResult{
		Observations: []DiscoveryObservation{{
			Offer:   request.Offers[0],
			Outcome: DiscoveryInconclusive,
			Observations: []Observation{{
				Parameter: "group",
				State:     ObservationUnavailable,
				Reason:    "not reported",
			}},
		}},
		Attempted:    1,
		Planned:      1,
		PlannedKnown: true,
		Stopped:      "operation limit reached",
	}
	called := false
	operation := DiscoveryOperationFunc(func(gotContext context.Context, gotRequest DiscoveryRequest) DiscoveryResult {
		called = true
		if gotContext != ctx {
			t.Error("operation did not receive the original context")
		}
		if !reflect.DeepEqual(gotRequest, request) {
			t.Errorf("request = %#v, want %#v", gotRequest, request)
		}
		return want
	})

	got := operation.Discover(ctx, request)
	if !called {
		t.Fatal("operation function was not called")
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("result = %#v, want %#v", got, want)
	}
}
