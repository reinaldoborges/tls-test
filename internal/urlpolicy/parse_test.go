package urlpolicy

import "testing"

func TestParseEnforcesHTTPSURLPolicy(t *testing.T) {
	tests := []struct {
		name       string
		raw        string
		wantReason RejectionReason
		wantURL    string
	}{
		{name: "absolute HTTPS URL with path and port", raw: "https://example.test:8443/path?check=1", wantURL: "https://example.test:8443/path?check=1"},
		{name: "default port", raw: "https://example.test:443/", wantURL: "https://example.test:443/"},
		{name: "scheme case is normalized by URL parsing", raw: "HTTPS://example.test/", wantURL: "https://example.test/"},
		{name: "HTTP scheme is rejected", raw: "http://example.test/", wantReason: ReasonHTTPSRequired},
		{name: "opaque URL is rejected", raw: "https:opaque", wantReason: ReasonAbsoluteURLRequired},
		{name: "missing host is rejected", raw: "https://", wantReason: ReasonAbsoluteURLRequired},
		{name: "userinfo is rejected", raw: "https://user:secret@example.test/", wantReason: ReasonUserInfoNotAllowed},
		{name: "zero port is rejected", raw: "https://example.test:0/", wantReason: ReasonInvalidPort},
		{name: "port above range is rejected", raw: "https://example.test:65536/", wantReason: ReasonInvalidPort},
		{name: "malformed port syntax is rejected", raw: "https://example.test:not-a-port/", wantReason: ReasonMalformedURL},
		{name: "malformed URL is rejected", raw: "https://[::1", wantReason: ReasonMalformedURL},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parsed, reason := Parse(test.raw)
			if test.wantReason == "" {
				if reason != ReasonNone {
					t.Fatalf("Parse(%q) rejection = %q, want acceptance", test.raw, reason)
				}
				if parsed == nil || parsed.String() != test.wantURL {
					t.Fatalf("Parse(%q) URL = %v, want parsed URL", test.raw, parsed)
				}
				return
			}
			if parsed != nil || reason != test.wantReason {
				t.Fatalf("Parse(%q) = (%v, %q), want (nil, %q)", test.raw, parsed, reason, test.wantReason)
			}
		})
	}
}
