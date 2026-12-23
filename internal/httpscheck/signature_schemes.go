package httpscheck

import (
	"crypto/tls"
	"fmt"
	"strings"
)

// SignatureScheme identifies a TLS signature scheme by its IANA name and ID.
type SignatureScheme struct {
	ID   uint16
	Name string
	// GoSupported does not imply the Go client can explicitly constrain its offer.
	GoSupported bool
}

var signatureSchemeCatalog = []SignatureScheme{
	{ID: 0x0201, Name: "rsa_pkcs1_sha1", GoSupported: true},
	{ID: 0x0203, Name: "ecdsa_sha1", GoSupported: true},
	{ID: 0x0401, Name: "rsa_pkcs1_sha256", GoSupported: true},
	{ID: 0x0403, Name: "ecdsa_secp256r1_sha256", GoSupported: true},
	{ID: 0x0501, Name: "rsa_pkcs1_sha384", GoSupported: true},
	{ID: 0x0503, Name: "ecdsa_secp384r1_sha384", GoSupported: true},
	{ID: 0x0601, Name: "rsa_pkcs1_sha512", GoSupported: true},
	{ID: 0x0603, Name: "ecdsa_secp521r1_sha512", GoSupported: true},
	{ID: 0x0804, Name: "rsa_pss_rsae_sha256", GoSupported: true},
	{ID: 0x0805, Name: "rsa_pss_rsae_sha384", GoSupported: true},
	{ID: 0x0806, Name: "rsa_pss_rsae_sha512", GoSupported: true},
	{ID: 0x0807, Name: "ed25519", GoSupported: true},
	{ID: 0x0808, Name: "ed448"},
	{ID: 0x0809, Name: "rsa_pss_pss_sha256"},
	{ID: 0x080a, Name: "rsa_pss_pss_sha384"},
	{ID: 0x080b, Name: "rsa_pss_pss_sha512"},
	{ID: 0x081a, Name: "ecdsa_brainpoolP256r1tls13_sha256"},
	{ID: 0x081b, Name: "ecdsa_brainpoolP384r1tls13_sha384"},
	{ID: 0x081c, Name: "ecdsa_brainpoolP512r1tls13_sha512"},
	{ID: 0x0904, Name: "mldsa44", GoSupported: true},
	{ID: 0x0905, Name: "mldsa65", GoSupported: true},
	{ID: 0x0906, Name: "mldsa87", GoSupported: true},
}

// SignatureSchemeCatalog returns the known TLS signature schemes in stable
// display order.
func SignatureSchemeCatalog() []SignatureScheme {
	return append([]SignatureScheme(nil), signatureSchemeCatalog...)
}

// ParseSignatureSchemes parses a default, empty, or exact comma-separated
// signature-scheme selection. The boolean reports whether the value is
// explicit.
func ParseSignatureSchemes(value string) ([]uint16, bool, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "default") {
		return nil, false, nil
	}
	if strings.EqualFold(value, "none") {
		return []uint16{}, true, nil
	}

	byName := make(map[string]uint16, len(signatureSchemeCatalog))
	for _, scheme := range signatureSchemeCatalog {
		byName[scheme.Name] = scheme.ID
	}
	selected := make([]uint16, 0)
	seen := make(map[uint16]bool)
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		id, ok := byName[name]
		if !ok {
			return selected, true, fmt.Errorf("signature scheme %q is unsupported or unknown", name)
		}
		if seen[id] {
			return selected, true, fmt.Errorf("duplicate signature scheme %q", name)
		}
		seen[id] = true
		selected = append(selected, id)
	}
	return selected, true, nil
}

// ValidateSignatureSchemes rejects exact offers that the selected Go client
// cannot express. Signatures are inactive when only TLS 1.0 or 1.1 is enabled.
func (o TLSOptions) ValidateSignatureSchemes(discovery bool) error {
	var maxVersion uint16
	var err error
	if discovery {
		_, maxVersion, _, err = o.versionBounds()
	} else {
		_, maxVersion, _, err = o.versionRange()
	}
	if err != nil {
		return err
	}
	return o.validateSignatureSchemes(maxVersion)
}

func (o TLSOptions) validateSignatureSchemes(maxVersion uint16) error {
	if o.SignatureSchemes == nil || maxVersion < tls.VersionTLS12 {
		return nil
	}
	if len(o.SignatureSchemes) == 0 {
		return fmt.Errorf("select at least one TLS signature scheme")
	}
	seen := make(map[uint16]bool, len(o.SignatureSchemes))
	for _, id := range o.SignatureSchemes {
		scheme, ok := signatureSchemeForID(id)
		if !ok {
			return fmt.Errorf("TLS signature scheme %#04x is unsupported or locally unavailable", id)
		}
		if seen[id] {
			return fmt.Errorf("duplicate TLS signature scheme %s", scheme.Name)
		}
		seen[id] = true
		if !scheme.GoSupported {
			return fmt.Errorf("TLS signature scheme %s is unsupported by the Go TLS client", scheme.Name)
		}
	}
	return fmt.Errorf("explicit TLS signature scheme selection is unsupported by the Go TLS client; it cannot constrain its advertised signature_algorithms offer")
}

func signatureSchemeForID(id uint16) (SignatureScheme, bool) {
	for _, scheme := range signatureSchemeCatalog {
		if scheme.ID == id {
			return scheme, true
		}
	}
	return SignatureScheme{}, false
}
