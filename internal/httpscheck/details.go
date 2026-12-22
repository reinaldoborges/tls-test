package httpscheck

import (
	"crypto/tls"
	"strings"
)

type cipherDetails struct {
	algorithm string
	keyLength string
	mode      string
	mac       string
	hash      string
	tls13     bool
}

func cipherSuiteDetails(id uint16) (cipherDetails, bool) {
	var d cipherDetails
	switch id {
	case tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA:
		d.algorithm, d.keyLength, d.mode = "RC4", "128 bits", "stream cipher"
	case tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:
		d.algorithm, d.keyLength, d.mode = "3DES", "168 bits (192 bits including parity)", "CBC"
	case tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256:
		d.algorithm, d.keyLength, d.mode = "AES", "128 bits", "CBC"
	case tls.TLS_RSA_WITH_AES_256_CBC_SHA, tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:
		d.algorithm, d.keyLength, d.mode = "AES", "256 bits", "CBC"
	case tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_AES_128_GCM_SHA256:
		d.algorithm, d.keyLength, d.mode = "AES", "128 bits", "GCM (AEAD)"
	case tls.TLS_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_AES_256_GCM_SHA384:
		d.algorithm, d.keyLength, d.mode = "AES", "256 bits", "GCM (AEAD)"
	case tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_CHACHA20_POLY1305_SHA256:
		d.algorithm, d.keyLength, d.mode = "ChaCha20", "256 bits", "Poly1305 (AEAD)"
	case 0x1304:
		d.algorithm, d.keyLength, d.mode = "AES", "128 bits", "CCM (AEAD)"
	case 0x1305:
		d.algorithm, d.keyLength, d.mode = "AES", "128 bits", "CCM (AEAD, 8-byte tag)"
	default:
		return cipherDetails{}, false
	}
	d.tls13 = id >= 0x1301 && id <= 0x1305
	name := tls.CipherSuiteName(id)
	if id == 0x1304 || id == 0x1305 || strings.HasSuffix(name, "SHA256") {
		d.hash = "SHA-256"
	} else if strings.HasSuffix(name, "SHA384") {
		d.hash = "SHA-384"
	}
	if d.mode == "CBC" || d.mode == "stream cipher" {
		d.mac = "SHA-1"
		if d.hash == "SHA-256" {
			d.mac = "SHA-256"
		}
	}
	return d, true
}

func suiteHashDetails(d cipherDetails, version uint16) string {
	switch {
	case d.tls13 && version == tls.VersionTLS13:
		return d.hash + " (TLS 1.3 HKDF and transcript)"
	case !d.tls13 && version == tls.VersionTLS12:
		hash := d.hash
		if hash == "" {
			hash = "SHA-256"
		}
		prf := hash + " (TLS 1.2 PRF)"
		if d.mac != "" {
			return d.mac + " (record MAC); " + prf
		}
		return prf
	case !d.tls13 && d.mac != "" && d.hash == "" && (version == tls.VersionTLS10 || version == tls.VersionTLS11):
		return d.mac + " (record MAC); MD5/SHA-1 (TLS 1.0/1.1 PRF)"
	}
	return ""
}

func populateDetailResult(result *TLSResult, state tls.ConnectionState) {
	result.CipherAlgorithm = result.CipherSuiteObservation
	result.CipherKeyLength = result.CipherSuiteObservation
	result.CipherMode = result.CipherSuiteObservation
	result.SuiteHash = result.CipherSuiteObservation
	if state.CipherSuite != 0 {
		result.CipherAlgorithm = unavailableValue("cipher details are not known for this suite")
		result.CipherKeyLength = result.CipherAlgorithm
		result.CipherMode = result.CipherAlgorithm
		result.SuiteHash = result.CipherAlgorithm
		if details, ok := cipherSuiteDetails(state.CipherSuite); ok {
			result.CipherAlgorithm = tlsObservation(details.algorithm, state.HandshakeComplete)
			result.CipherKeyLength = tlsObservation(details.keyLength, state.HandshakeComplete)
			result.CipherMode = tlsObservation(details.mode, state.HandshakeComplete)
			if hash := suiteHashDetails(details, state.Version); hash != "" {
				result.SuiteHash = tlsObservation(hash, state.HandshakeComplete)
			} else {
				result.SuiteHash = unavailableValue("suite hash role is unknown without a compatible observed TLS version")
			}
		}
	}
	result.GroupDetails = result.NegotiatedGroup
	if state.CurveID != 0 {
		result.GroupDetails = unavailableValue("details are not known for this group")
		var details string
		switch state.CurveID {
		case tls.X25519:
			details = "X25519 (255-bit field)"
		case tls.CurveP256:
			details = "P-256 (256-bit curve)"
		case tls.CurveP384:
			details = "P-384 (384-bit curve)"
		case tls.CurveP521:
			details = "P-521 (521-bit curve)"
		case tls.X25519MLKEM768:
			details = "X25519 (255-bit field); ML-KEM-768 (parameter set)"
		case tls.SecP256r1MLKEM768:
			details = "P-256 (256-bit curve); ML-KEM-768 (parameter set)"
		case tls.SecP384r1MLKEM1024:
			details = "P-384 (384-bit curve); ML-KEM-1024 (parameter set)"
		case tls.MLKEM1024:
			details = "ML-KEM-1024 (parameter set)"
		}
		if details != "" {
			result.GroupDetails = tlsObservation(details, state.HandshakeComplete)
		}
	}
}
