// Package discoveryversions parses the TLS versions selected for discovery.
package discoveryversions

import (
	"crypto/tls"
	"fmt"
	"strings"
)

// ErrorKind identifies why a discovery version token could not be parsed.
type ErrorKind string

const (
	// InvalidToken means a token is not a supported TLS version.
	InvalidToken ErrorKind = "invalid"
	// DuplicateToken means the token selects a version already present.
	DuplicateToken ErrorKind = "duplicate"
)

// ParseError preserves both the input token and its normalized form.
type ParseError struct {
	Kind          ErrorKind
	OriginalToken string
	TrimmedToken  string
}

func (err *ParseError) Error() string {
	return fmt.Sprintf("%s discovery version %q", err.Kind, err.TrimmedToken)
}

// Parse returns selected TLS versions. Empty selections are left to callers
// to accept or reject according to their own configuration policy.
func Parse(value string) ([]uint16, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}

	versions := make([]uint16, 0)
	seen := make(map[uint16]bool)
	for _, originalToken := range strings.Split(value, ",") {
		trimmedToken := strings.TrimSpace(originalToken)
		var version uint16
		switch trimmedToken {
		case "1.0":
			version = tls.VersionTLS10
		case "1.1":
			version = tls.VersionTLS11
		case "1.2":
			version = tls.VersionTLS12
		case "1.3":
			version = tls.VersionTLS13
		default:
			return nil, &ParseError{Kind: InvalidToken, OriginalToken: originalToken, TrimmedToken: trimmedToken}
		}
		if seen[version] {
			return nil, &ParseError{Kind: DuplicateToken, OriginalToken: originalToken, TrimmedToken: trimmedToken}
		}
		seen[version] = true
		versions = append(versions, version)
	}
	return versions, nil
}
