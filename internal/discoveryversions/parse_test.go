package discoveryversions

import (
	"crypto/tls"
	"errors"
	"reflect"
	"testing"
)

func TestParseDiscoveryVersions(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []uint16
	}{
		{name: "all supported versions", input: "1.0,1.1,1.2,1.3", want: []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13}},
		{name: "surrounding whitespace", input: " 1.2 , 1.3 ", want: []uint16{tls.VersionTLS12, tls.VersionTLS13}},
		{name: "empty selection", input: "  ", want: nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := Parse(test.input)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("Parse(%q) = %v, want %v", test.input, got, test.want)
			}
		})
	}
}

func TestParseDiscoveryVersionFailuresPreserveTokens(t *testing.T) {
	tests := []struct {
		name          string
		input         string
		kind          ErrorKind
		originalToken string
		trimmedToken  string
	}{
		{name: "invalid", input: "1.2,  invalid ", kind: InvalidToken, originalToken: "  invalid ", trimmedToken: "invalid"},
		{name: "duplicate", input: "1.2, 1.2 ", kind: DuplicateToken, originalToken: " 1.2 ", trimmedToken: "1.2"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := Parse(test.input)
			var parseError *ParseError
			if !errors.As(err, &parseError) {
				t.Fatalf("Parse(%q) error = %v, want *ParseError", test.input, err)
			}
			if parseError.Kind != test.kind || parseError.OriginalToken != test.originalToken || parseError.TrimmedToken != test.trimmedToken {
				t.Fatalf("Parse(%q) error = %+v, want kind %q and tokens %q / %q", test.input, parseError, test.kind, test.originalToken, test.trimmedToken)
			}
		})
	}
}
