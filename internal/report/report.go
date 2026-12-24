// Package report generates privacy-conscious reports independently of the UI.
package report

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/reinaldoborges/tls-test/internal/operation"
)

// Options controls whether reports include full response headers and URL queries.
type Options struct {
	FullHeaders bool
	FullQueries bool
}

// OperationMetadata records provenance known for a genuine operation result.
// An empty backend means the producing implementation is unknown.
type OperationMetadata struct {
	Backend     string
	CompletedAt time.Time
}

type operationInputs struct {
	URL              string                `json:"url"`
	Trust            operation.TrustPolicy `json:"trust"`
	Offers           operation.Offer       `json:"offers"`
	CustomCAProvided bool                  `json:"custom_ca_provided"`
}

type discoveryInputs struct {
	HTTPS       operationInputs   `json:"https"`
	Offers      []operation.Offer `json:"offers,omitempty"`
	MaxAttempts int               `json:"max_attempts,omitempty"`
	MaxDuration string            `json:"max_duration,omitempty"`
}

// HTTPSOperation reports a result produced by an injected backend-neutral
// operation. CA material and response-body contents are never included.
func HTTPSOperation(request operation.HTTPSRequest, result operation.HTTPSResult, metadata OperationMetadata, options Options) (string, error) {
	headers := result.HTTP.Headers
	bodyBytes, truncated := len(result.HTTP.Body), result.HTTP.BodyTruncated
	result.HTTP.Body = nil
	result.HTTP.Headers = nil
	requestInputs := operationInputs{
		URL: request.URL, Trust: request.Trust, Offers: request.Offer,
		CustomCAProvided: len(request.AdditionalCAPEM) > 0,
	}
	redact := newRedactor(headers, options, request.URL)
	summary := neutralHTTPSummary(result, metadata)
	return documentWithMetadata("HTTPS test", summary, redact, options, metadata, []section{
		{"Outcome and observations", result, false},
		{"Inputs", requestInputs, false},
		{"Response body", fmt.Sprintf("%d bytes retained; truncated: %t; contents omitted", bodyBytes, truncated), false},
		{"Response headers", headerLines(headers, redact, options), true},
		{"Certificate terminology", certificateTerminology, false},
	})
}

// HTTPS reports a backend-neutral HTTPS operation result without additional
// provenance metadata.
func HTTPS(request operation.HTTPSRequest, result operation.HTTPSResult, options Options) (string, error) {
	return HTTPSOperation(request, result, OperationMetadata{}, options)
}

// DiscoveryOperation reports genuine discovery observations and the exact
// backend-neutral offers requested.
func DiscoveryOperation(request operation.DiscoveryRequest, result operation.DiscoveryResult, metadata OperationMetadata, options Options) (string, error) {
	target := request.HTTPS.URL
	redact := newRedactor(nil, options, target)
	inputs := discoveryInputs{
		HTTPS: operationInputs{
			URL: target, Trust: request.HTTPS.Trust, Offers: operation.Offer{},
			CustomCAProvided: len(request.HTTPS.AdditionalCAPEM) > 0,
		},
		Offers: request.Offers, MaxAttempts: request.MaxAttempts,
	}
	if request.MaxDuration > 0 {
		inputs.MaxDuration = request.MaxDuration.String()
	}
	summary := neutralDiscoverySummary(request, result, metadata)
	return documentWithMetadata("Server capability discovery", summary, redact, options, metadata, []section{
		{"Outcome and observations (not a complete inventory)", result, false},
		{"Inputs", inputs, false},
		{"Certificate terminology", certificateTerminology, false},
	})
}

// Discovery reports a backend-neutral discovery result without additional
// provenance metadata.
func Discovery(request operation.DiscoveryRequest, result operation.DiscoveryResult, options Options) (string, error) {
	return DiscoveryOperation(request, result, OperationMetadata{}, options)
}

func neutralHTTPSummary(result operation.HTTPSResult, metadata OperationMetadata) string {
	var summary strings.Builder
	if result.Failure != nil {
		if result.Failure.Stage != "" {
			fmt.Fprintf(&summary, "HTTPS test failed at %s stage: %s", result.Failure.Stage, result.Failure.Message)
		} else {
			fmt.Fprintf(&summary, "HTTPS test failed: %s", result.Failure.Message)
		}
	} else if result.HTTP.Status != "" {
		fmt.Fprintf(&summary, "HTTPS test completed; HTTP %s", result.HTTP.Status)
		if result.HTTP.StatusCode != 0 {
			fmt.Fprintf(&summary, " (%d)", result.HTTP.StatusCode)
		}
	} else {
		summary.WriteString("HTTPS test completed.")
	}
	verification := string(result.CertificateVerification.Status)
	if verification == "" {
		verification = formatOperationObservation(result.Verification, "")
	}
	fmt.Fprintf(&summary, "\nTLS: %s; verification: %s", result.TLS.Status, verification)
	if result.CertificateVerification.Reason != "" {
		fmt.Fprintf(&summary, "\nVerification reason: %s", result.CertificateVerification.Reason)
	}
	fmt.Fprintf(&summary, "\nTLS: %s\nTLS version: %s\nCipher suite: %s\nKey exchange group: %s\nHandshake signature: %s\nALPN: %s\nSession resumption: %s",
		result.TLS.Status,
		formatOperationObservation(result.TLS.VersionObservation, result.TLS.Version),
		formatOperationObservation(result.TLS.CipherSuiteObservation, result.TLS.CipherSuite),
		formatOperationObservation(result.TLS.NegotiatedGroup, ""),
		formatOperationObservation(result.TLS.HandshakeSignature, ""),
		formatOperationObservation(result.TLS.ALPNObservation, result.TLS.ALPN),
		formatOperationObservation(result.TLS.Resumption, ""))
	fmt.Fprintf(&summary, "\nCipher algorithm: %s\nCipher key length: %s\nCipher mode: %s\nSuite hash: %s\nGroup details: %s",
		formatOperationObservation(result.TLS.CipherAlgorithm, ""),
		formatOperationObservation(result.TLS.CipherKeyLength, ""),
		formatOperationObservation(result.TLS.CipherMode, ""),
		formatOperationObservation(result.TLS.SuiteHash, ""),
		formatOperationObservation(result.TLS.GroupDetails, ""))
	if result.TLS.RevocationChecked {
		summary.WriteString("\nCertificate revocation: checked")
	} else {
		summary.WriteString("\nCertificate revocation: not checked")
	}
	if verification == string(operation.StatusUnverified) {
		summary.WriteString("\nWARNING: UNVERIFIED — certificate and hostname verification were disabled.")
	}
	return summary.String()
}

func formatOperationObservation(observation operation.Observation, fallback string) string {
	switch observation.State {
	case operation.ObservationNegotiated:
		if observation.Value != "" {
			return observation.Value
		}
		return "not negotiated"
	case operation.ObservationObserved:
		return "observed, not confirmed negotiated: " + observation.Value
	case operation.ObservationNotNegotiated:
		return "not negotiated"
	case operation.ObservationUnavailable:
		if observation.Reason != "" {
			return "unavailable (" + observation.Reason + ")"
		}
		return "unavailable"
	case operation.ObservationInapplicable:
		if observation.Reason != "" {
			return "inapplicable (" + observation.Reason + ")"
		}
		return "inapplicable"
	case operation.ObservationNotObserved:
		if observation.Reason != "" {
			return "not yet observed (" + observation.Reason + ")"
		}
		return "not yet observed"
	default:
		if observation.Available || observation.Value != "" {
			return observation.Value
		}
		if fallback != "" {
			return fallback
		}
		if observation.Reason != "" {
			return "unavailable (" + observation.Reason + ")"
		}
		return "unavailable"
	}
}

func neutralDiscoverySummary(request operation.DiscoveryRequest, result operation.DiscoveryResult, metadata OperationMetadata) string {
	var summary strings.Builder
	switch {
	case result.Stopped == "":
		summary.WriteString("Server capability discovery completed.")
	case strings.Contains(strings.ToLower(result.Stopped), "cancel"):
		summary.WriteString("Server capability discovery cancelled.")
	default:
		summary.WriteString("Server capability discovery stopped.")
	}
	fmt.Fprintf(&summary, "\nCompleted observations: %d\nAttempted: %d", len(result.Observations), result.Attempted)
	fmt.Fprintf(&summary, "\n%d handshakes; elapsed %s", result.Attempted, result.Elapsed.Round(time.Millisecond))
	if result.PlannedKnown {
		fmt.Fprintf(&summary, "; %d planned combinations; %d unattempted", result.Planned, result.Unattempted)
	} else {
		summary.WriteString("; planned and unattempted combinations unknown")
	}
	counts := result.OutcomeCounts
	if counts == nil {
		counts = make(map[operation.DiscoveryOutcome]int)
		for _, observation := range result.Observations {
			counts[observation.Outcome]++
		}
	}
	for _, outcome := range []operation.DiscoveryOutcome{
		operation.DiscoveryAccepted, operation.DiscoveryMismatch, operation.DiscoveryRejected,
		operation.DiscoveryInconclusive, operation.DiscoveryLocalLimit, operation.DiscoveryInapplicable,
	} {
		if count := counts[outcome]; count > 0 {
			fmt.Fprintf(&summary, "\n%s: %d", outcome, count)
		}
	}
	if result.Stopped != "" {
		fmt.Fprintf(&summary, "\nStop reason: %s", result.Stopped)
		if len(result.Observations) > 0 {
			summary.WriteString("\nPartial results retained; untested combinations remain unknown.")
		}
	}
	if request.HTTPS.Trust == operation.TrustUnverified {
		summary.WriteString("\nWARNING: UNVERIFIED — certificate and hostname verification were disabled.")
	}
	summary.WriteString("\nThis is not a complete inventory; rejection does not establish server-wide non-support.")
	return summary.String()
}

func observedOperationValue(primary, fallback operation.Observation) string {
	if primary.State != "" {
		return string(primary.State)
	}
	if primary.Value != "" {
		return primary.Value
	}
	if fallback.State != "" {
		return string(fallback.State)
	}
	if fallback.Value != "" {
		return fallback.Value
	}
	return "unavailable"
}

type section struct {
	title     string
	value     any
	sanitized bool
}

const certificateTerminology = "PeerCertificates are sent by the peer; VerifiedChains are built by certificate verification. PublicKey describes the certificate public key; Signature is the certificate issuer signature algorithm, not the TLS handshake signature scheme. RevocationChecked reports whether revocation was checked."

func documentWithMetadata(title, summary string, redact redactor, options Options, metadata OperationMetadata, sections []section) (string, error) {
	var out strings.Builder
	fmt.Fprintf(&out, "# %s report\n\n", title)
	if metadata.Backend != "" {
		fmt.Fprintf(&out, "Backend: %s\n", redact.text(metadata.Backend))
	}
	if !metadata.CompletedAt.IsZero() {
		fmt.Fprintf(&out, "Completed: %s\n", metadata.CompletedAt.Format(time.RFC3339))
	}
	if metadata.Backend != "" || !metadata.CompletedAt.IsZero() {
		out.WriteByte('\n')
	}
	out.WriteString("## Outcome summary\n\n")
	for _, line := range strings.Split(summary, "\n") {
		fmt.Fprintf(&out, "    %s\n", redact.text(line))
	}
	out.WriteByte('\n')
	out.WriteString("WARNING: certificate and test details may still contain sensitive data.\n\n")
	if !options.FullQueries {
		out.WriteString("URL queries are masked as [query masked]; text after a query may also be omitted.\n\n")
	}
	if !options.FullHeaders {
		out.WriteString("Response header values are masked as [header value masked].\n\n")
	} else {
		out.WriteString("WARNING: Full response header values may contain URL queries and other sensitive data.\n\n")
	}
	for _, s := range sections {
		b, err := json.Marshal(s.value)
		if err != nil {
			return "", fmt.Errorf("cannot safely encode %s: %w", s.title, err)
		}
		var value any
		if err := json.Unmarshal(b, &value); err != nil {
			return "", fmt.Errorf("cannot safely sanitize %s: %w", s.title, err)
		}
		if !s.sanitized {
			value, err = redact.value(value)
			if err != nil {
				return "", err
			}
		}
		b, err = json.MarshalIndent(value, "", "  ")
		if err != nil {
			return "", fmt.Errorf("cannot safely encode %s: %w", s.title, err)
		}
		fmt.Fprintf(&out, "## %s\n\n", s.title)
		for _, line := range strings.Split(string(b), "\n") {
			fmt.Fprintf(&out, "    %s\n", line)
		}
		out.WriteByte('\n')
	}
	return out.String(), nil
}

type redactor struct {
	headers      []string
	queries      bool
	knownQueries []string
	replacer     *strings.Replacer
}

func newRedactor(headers http.Header, options Options, target string) redactor {
	r := redactor{queries: !options.FullQueries}
	if r.queries {
		r.addQuery(target)
		for _, values := range headers {
			for _, value := range values {
				for _, word := range strings.Fields(value) {
					r.addQuery(word)
				}
			}
		}
	}
	if !options.FullHeaders {
		for _, values := range headers {
			for _, value := range values {
				if value != "" {
					r.headers = append(r.headers, value)
				}
			}
		}
	}
	type replacement struct{ text, mask string }
	var replacements []replacement
	for _, value := range r.headers {
		replacements = append(replacements, replacement{value, "[header value masked]"})
	}
	for _, value := range r.knownQueries {
		replacements = append(replacements, replacement{value, "[query masked]"})
	}
	sort.SliceStable(replacements, func(i, j int) bool { return len(replacements[i].text) > len(replacements[j].text) })
	var pairs []string
	for _, replacement := range replacements {
		pairs = append(pairs, replacement.text, replacement.mask)
	}
	r.replacer = strings.NewReplacer(pairs...)
	return r
}

func (r *redactor) addQuery(s string) {
	i := strings.IndexByte(s, '?')
	if i < 0 {
		return
	}
	query := strings.SplitN(s[i+1:], "#", 2)[0]
	if query == "" {
		return
	}
	r.knownQueries = append(r.knownQueries, query)
	if decoded, err := url.QueryUnescape(query); err == nil && decoded != query {
		r.knownQueries = append(r.knownQueries, decoded)
	}
}

func (r redactor) text(s string) string {
	if r.queries {
		if i := strings.IndexByte(s, '?'); i >= 0 {
			return r.replacer.Replace(s[:i]) + "?[query masked]"
		}
	}
	return r.replacer.Replace(s)
}

func (r redactor) value(v any) (any, error) {
	switch v := v.(type) {
	case string:
		return r.text(v), nil
	case []any:
		for i := range v {
			var err error
			v[i], err = r.value(v[i])
			if err != nil {
				return nil, err
			}
		}
	case map[string]any:
		m := make(map[string]any, len(v))
		for key, val := range v {
			key = r.text(key)
			if _, exists := m[key]; exists {
				return nil, fmt.Errorf("cannot safely mask duplicate report keys")
			}
			var err error
			m[key], err = r.value(val)
			if err != nil {
				return nil, err
			}
		}
		return m, nil
	}
	return v, nil
}

// Header lines are encoded separately so opted-in values can remain whole.
func headerLines(headers http.Header, r redactor, options Options) []string {
	var lines []string
	for name, values := range headers {
		for _, value := range values {
			if !options.FullHeaders {
				value = "[header value masked]"
			}
			lines = append(lines, r.text(name)+": "+value)
		}
	}
	sort.Strings(lines)
	return lines
}
