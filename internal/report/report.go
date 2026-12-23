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

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

// Options controls whether reports include full response headers and URL queries.
type Options struct {
	FullHeaders bool
	FullQueries bool
}

type inputs struct {
	URL                  string
	Backend              httpscheck.Backend
	CustomCARequested    bool
	TrustOnlyCustomRoots bool
	SkipVerification     bool
	MaxResponseBytes     int64
	TLS                  httpscheck.TLSOptions
}

func testInputs(c httpscheck.Config) inputs {
	return inputs{c.URL, httpscheck.SelectedBackend(c.Backend), c.CustomCARequested || len(c.AdditionalCAPEM) > 0, c.TrustOnlyCustomRoots, c.SkipVerification, c.MaxResponseBytes, c.TLS}
}

// HTTPS omits response body contents, which may contain arbitrary secrets.
func HTTPS(config httpscheck.Config, result httpscheck.Result, options Options) (string, error) {
	headers := result.HTTP.Headers
	bodyBytes, truncated := len(result.HTTP.Body), result.HTTP.BodyTruncated
	result.HTTP.Headers = nil
	result.HTTP.Body = nil
	redact := newRedactor(headers, options, config.URL)
	return document("HTTPS test", httpsSummary(config, result), redact, options, []section{
		{"Certificate terminology", certificateTerminology, false},
		{"Outcome and observations", result, false},
		{"Inputs", testInputs(config), false},
		{"Response body", fmt.Sprintf("%d bytes retained; truncated: %t; contents omitted", bodyBytes, truncated), false},
		{"Response headers", headerLines(headers, redact, options), true},
	})
}

// Discovery includes completed observations even when the run stopped early.
func Discovery(config httpscheck.DiscoveryConfig, result httpscheck.DiscoveryResult, options Options) (string, error) {
	redact := newRedactor(nil, options, config.Config.URL)
	return document("Server capability discovery", discoverySummary(config, result), redact, options, []section{
		{"Certificate terminology", certificateTerminology, false},
		{"Outcome and observations (not a complete inventory)", result, false},
		{"Inputs", struct {
			HTTPS           inputs
			Versions        []uint16
			DefaultVersions bool
			MaxAttempts     int
			MaxDuration     string
		}{testInputs(config.Config), config.Versions, config.DefaultVersions, config.MaxAttempts, config.MaxDuration.String()}, false},
	})
}

type section struct {
	title     string
	value     any
	sanitized bool
}

const certificateTerminology = "PeerCertificates are sent by the peer; VerifiedChains are built by certificate verification. PublicKey describes the certificate public key; Signature is the certificate issuer signature algorithm, not the TLS handshake signature scheme. RevocationChecked reports whether revocation was checked."

func document(title, summary string, redact redactor, options Options, sections []section) (string, error) {
	var out strings.Builder
	fmt.Fprintf(&out, "# %s report\n\n", title)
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

func httpsSummary(config httpscheck.Config, result httpscheck.Result) string {
	var summary strings.Builder
	if result.Failure != nil {
		fmt.Fprintf(&summary, "HTTPS test failed at %s stage: %s\n", result.Failure.Stage, result.Failure.Message)
	} else {
		fmt.Fprintf(&summary, "HTTPS test completed; HTTP %s", result.HTTP.Status)
		if result.HTTP.StatusCode != 0 {
			fmt.Fprintf(&summary, " (%d)", result.HTTP.StatusCode)
		}
		summary.WriteByte('\n')
	}
	fmt.Fprintf(&summary, "Backend: %s\nTLS: %s; verification: %s", httpscheck.SelectedBackend(config.Backend), result.TLS.Status, result.Verification.Status)
	if result.Verification.Reason != "" {
		fmt.Fprintf(&summary, "\nVerification reason: %s", result.Verification.Reason)
	}
	if result.TLS.RevocationChecked {
		summary.WriteString("\nCertificate revocation: checked")
	} else {
		summary.WriteString("\nCertificate revocation: not checked")
	}
	fmt.Fprintf(&summary, "\nTLS version: %s\nCipher suite: %s\nKey exchange group: %s\nHandshake signature: %s\nALPN: %s\nSession resumption: %s",
		observedValue(result.TLS.VersionObservation, result.TLS.Version),
		observedValue(result.TLS.CipherSuiteObservation, result.TLS.CipherSuite),
		observedValue(result.TLS.NegotiatedGroup, ""),
		observedValue(result.TLS.HandshakeSignature, ""),
		observedValue(result.TLS.ALPNObservation, result.TLS.ALPN),
		observedValue(result.TLS.Resumption, ""))
	fmt.Fprintf(&summary, "\nCipher algorithm: %s\nCipher key length: %s\nCipher mode: %s\nSuite hash: %s\nGroup details: %s",
		observedValue(result.TLS.CipherAlgorithm, ""),
		observedValue(result.TLS.CipherKeyLength, ""),
		observedValue(result.TLS.CipherMode, ""),
		observedValue(result.TLS.SuiteHash, ""),
		observedValue(result.TLS.GroupDetails, ""))
	if config.SkipVerification || result.Verification.Status == httpscheck.StatusUnverified {
		summary.WriteString("\nWARNING: UNVERIFIED — certificate and hostname verification were disabled.")
	}
	return summary.String()
}

func observedValue(observation httpscheck.ObservedValue, legacy string) string {
	switch observation.State {
	case httpscheck.ObservationNegotiated:
		if observation.Value == "" {
			return "not negotiated"
		}
		return observation.Value
	case httpscheck.ObservationObserved:
		return "observed, not confirmed negotiated: " + observation.Value
	case httpscheck.ObservationNotNegotiated:
		return "not negotiated"
	case httpscheck.ObservationUnavailable:
		if observation.Reason != "" {
			return "unavailable (" + observation.Reason + ")"
		}
		return "unavailable"
	case httpscheck.ObservationInapplicable:
		if observation.Reason != "" {
			return "inapplicable (" + observation.Reason + ")"
		}
		return "inapplicable"
	case httpscheck.ObservationUnobserved:
		if observation.Reason != "" {
			return "not yet observed (" + observation.Reason + ")"
		}
		return "not yet observed"
	default:
		if observation.Available {
			return observation.Value
		}
		if legacy != "" {
			return legacy
		}
		if observation.Reason != "" {
			return "unavailable (" + observation.Reason + ")"
		}
		return "unavailable"
	}
}

func discoverySummary(config httpscheck.DiscoveryConfig, result httpscheck.DiscoveryResult) string {
	var summary strings.Builder
	switch {
	case result.Stopped == "":
		summary.WriteString("Server capability discovery completed.")
	case strings.Contains(strings.ToLower(result.Stopped), "cancel"):
		summary.WriteString("Server capability discovery cancelled.")
	default:
		summary.WriteString("Server capability discovery stopped.")
	}
	fmt.Fprintf(&summary, "\nBackend: %s\nCompleted observations: %d", httpscheck.SelectedBackend(config.Config.Backend), len(result.Observations))
	fmt.Fprintf(&summary, "\n%d handshakes; elapsed %s", result.Attempted, result.Elapsed.Round(time.Millisecond))
	if result.PlannedKnown {
		fmt.Fprintf(&summary, "; %d planned combinations; %d unattempted", result.Planned, result.Unattempted)
	} else {
		summary.WriteString("; planned and unattempted combinations unknown")
	}
	for _, outcome := range []httpscheck.DiscoveryOutcome{
		httpscheck.DiscoveryAccepted, httpscheck.DiscoveryMismatch, httpscheck.DiscoveryRejected,
		httpscheck.DiscoveryInconclusive, httpscheck.DiscoveryLocalLimit, httpscheck.DiscoveryInapplicable,
	} {
		if count := result.OutcomeCounts[outcome]; count > 0 {
			fmt.Fprintf(&summary, "\n%s: %d", outcome, count)
		}
	}
	if result.Stopped != "" {
		fmt.Fprintf(&summary, "\nStop reason: %s", result.Stopped)
		if len(result.Observations) > 0 {
			summary.WriteString("\nPartial results retained; untested combinations remain unknown.")
		}
	}
	summary.WriteString("\nThis is not a complete inventory; rejection does not establish server-wide non-support.")
	if config.Config.SkipVerification {
		summary.WriteString("\nWARNING: UNVERIFIED — certificate and hostname verification were disabled.")
	}
	return summary.String()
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
