// Package urlpolicy defines the URL acceptance policy shared by HTTPS callers.
package urlpolicy

import (
	"net/url"
	"strconv"
)

// RejectionReason identifies why a URL did not satisfy the shared policy.
type RejectionReason string

const (
	// ReasonNone indicates that the URL satisfies the shared policy.
	ReasonNone RejectionReason = ""
	// ReasonMalformedURL indicates that the URL could not be parsed.
	ReasonMalformedURL RejectionReason = "malformed URL"
	// ReasonHTTPSRequired indicates that the parsed URL does not use https.
	ReasonHTTPSRequired RejectionReason = "HTTPS scheme required"
	// ReasonAbsoluteURLRequired indicates that the URL is opaque or has no host.
	ReasonAbsoluteURLRequired RejectionReason = "absolute HTTPS URL with host required"
	// ReasonUserInfoNotAllowed indicates that the URL contains user information.
	ReasonUserInfoNotAllowed RejectionReason = "URL user information is not allowed"
	// ReasonInvalidPort indicates that the URL port is outside the accepted range.
	ReasonInvalidPort RejectionReason = "URL port must be between 1 and 65535"
)

// Parse parses raw and applies the shared HTTPS URL acceptance policy.
// It returns a non-nil URL only when reason is ReasonNone.
func Parse(raw string) (*url.URL, RejectionReason) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, ReasonMalformedURL
	}
	if parsed.Scheme != "https" {
		return nil, ReasonHTTPSRequired
	}
	if parsed.Opaque != "" || parsed.Hostname() == "" {
		return nil, ReasonAbsoluteURLRequired
	}
	if parsed.User != nil {
		return nil, ReasonUserInfoNotAllowed
	}
	if port := parsed.Port(); port != "" {
		value, err := strconv.ParseUint(port, 10, 16)
		if err != nil || value == 0 {
			return nil, ReasonInvalidPort
		}
	}
	return parsed, ReasonNone
}
