package httpscheck

import (
	"crypto/fips140"
	"crypto/tls"
	"fmt"
	"os"
	"strings"
)

type exchangeInfo struct {
	class      string
	components []string
}

func groupInfo(id tls.CurveID) (exchangeInfo, bool) {
	switch id {
	case tls.X25519:
		return exchangeInfo{"classical", []string{"X25519"}}, true
	case tls.CurveP256:
		return exchangeInfo{"classical", []string{"P-256"}}, true
	case tls.CurveP384:
		return exchangeInfo{"classical", []string{"P-384"}}, true
	case tls.CurveP521:
		return exchangeInfo{"classical", []string{"P-521"}}, true
	case tls.X25519MLKEM768:
		return exchangeInfo{"hybrid", []string{"X25519", "ML-KEM-768"}}, true
	case tls.SecP256r1MLKEM768:
		return exchangeInfo{"hybrid", []string{"P-256", "ML-KEM-768"}}, true
	case tls.SecP384r1MLKEM1024:
		return exchangeInfo{"hybrid", []string{"P-384", "ML-KEM-1024"}}, true
	case tls.MLKEM1024:
		return exchangeInfo{"pure-PQC", []string{"ML-KEM-1024"}}, true
	}
	return exchangeInfo{}, false
}

func isRSASuite(id uint16) bool {
	return strings.HasPrefix(tls.CipherSuiteName(id), "TLS_RSA_WITH_")
}

// ValidateKeyExchange checks that the active groups can be expressed without
// local policy silently filtering the selection.
func (o TLSOptions) ValidateKeyExchange() error {
	_, max, _, err := o.versionBounds()
	if err != nil {
		return err
	}
	_, _, err = o.keyExchangeSettings(max)
	return err
}

func (o TLSOptions) keyExchangeSettings(max uint16) ([]tls.CurveID, []uint16, error) {
	min, _, _, err := o.versionBounds()
	if err != nil {
		return nil, nil, err
	}
	legacySuitesActive := min < tls.VersionTLS13
	groups := o.Groups
	if groups != nil && len(groups) == 0 {
		return nil, nil, fmt.Errorf("empty key exchange group selection is invalid")
	}
	if groups == nil && o.DisableHybrid {
		groups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	}
	if groups == nil {
		return nil, o.CipherSuites, nil
	}
	// Policy filtering is internal to crypto/tls and can silently remove a selection.
	if fips140.Enabled() {
		return nil, nil, fmt.Errorf("explicit key exchange groups are unavailable under local FIPS policy")
	}
	for _, setting := range strings.Split(os.Getenv("GODEBUG"), ",") {
		if strings.HasPrefix(setting, "tlskex=") && setting != "tlskex=all" && setting != "tlskex=" {
			return nil, nil, fmt.Errorf("explicit key exchange groups are unavailable under local %s policy", setting)
		}
	}
	seen := make(map[tls.CurveID]bool, len(groups))
	for _, id := range groups {
		info, ok := groupInfo(id)
		if !ok {
			return nil, nil, fmt.Errorf("key exchange group %#04x is unsupported or locally unavailable", id)
		}
		if seen[id] {
			return nil, nil, fmt.Errorf("duplicate key exchange group %s", id)
		}
		seen[id] = true
		if o.DisableHybrid && info.class == "hybrid" {
			return nil, nil, fmt.Errorf("hybrid group %s conflicts with disabling hybrid exchange", id)
		}
		if max < tls.VersionTLS13 && info.class != "classical" {
			return nil, nil, fmt.Errorf("group %s requires TLS 1.3", id)
		}
	}
	suites := o.CipherSuites
	if suites != nil {
		for _, id := range suites {
			if legacySuitesActive && isRSASuite(id) {
				return nil, nil, fmt.Errorf("RSA key exchange suite %s conflicts with group restrictions", tls.CipherSuiteName(id))
			}
		}
	} else {
		// Go 1.27's default ECDHE suites, excluding RSA key exchange even if
		// the local tlsrsakex setting enables it.
		suites = []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		}
	}
	return groups, suites, nil
}
