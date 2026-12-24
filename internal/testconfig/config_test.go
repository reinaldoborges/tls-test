package testconfig

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestBackendPersistence(t *testing.T) {
	for _, operation := range []Operation{HTTPSOperation, DiscoveryOperation} {
		for _, backend := range []httpscheck.Backend{httpscheck.BackendGo, httpscheck.BackendOpenSSL} {
			config := validConfig(operation)
			config.Backend = backend
			if operation == DiscoveryOperation {
				config.DiscoveryVersions = "1.2,1.3"
			}
			data, err := Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := Unmarshal(data)
			if err != nil || loaded.Backend != backend {
				t.Fatalf("round trip backend = %q, err = %v", loaded.Backend, err)
			}
		}
	}
	config := validConfig(HTTPSOperation)
	config.Backend = ""
	data, err := Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Unmarshal(data)
	if err != nil || loaded.Backend != httpscheck.BackendGo {
		t.Fatalf("default backend = %q, err = %v", loaded.Backend, err)
	}
	for _, invalid := range []string{
		strings.Replace(string(data), `"backend": "go",`, "", 1),
		strings.Replace(string(data), `"backend": "go"`, `"backend": ""`, 1),
		strings.Replace(string(data), `"backend": "go"`, `"backend": "unknown"`, 1),
		strings.Replace(string(data), `"backend": "go"`, `"backend": "go", "backend": "openssl"`, 1),
		strings.Replace(string(data), `"backend": "go"`, `"backend": "go", "Backend": "openssl"`, 1),
	} {
		if _, err := Unmarshal([]byte(invalid)); err == nil || !strings.Contains(err.Error(), "backend") {
			t.Fatalf("invalid backend accepted or unclear error: %v", err)
		}
	}
}

func TestRetainedCipherSelectionsMustBeRecognizable(t *testing.T) {
	config := validConfig(HTTPSOperation)
	config.Backend = httpscheck.BackendOpenSSL
	config.TLS.VersionMode = "default"
	config.TLS.CipherMode = "default"
	config.TLS.CipherSuites = "NOT_A_CIPHER"
	if _, err := Marshal(config); err == nil {
		t.Fatal("unrecognizable retained cipher was accepted")
	}
}

func TestHTTPSConfigurationRoundTrip(t *testing.T) {
	config := validConfig(HTTPSOperation)
	config.AdditionalCAPEM = testCA(t)
	data, err := Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if !equalConfig(config, loaded) {
		t.Fatalf("configuration changed across round trip:\n got: %#v\nwant: %#v", loaded, config)
	}
}

func TestTLS13CipherSuiteSelectionPersistsIndependently(t *testing.T) {
	config := validConfig(HTTPSOperation)
	config.Backend = httpscheck.BackendOpenSSL
	config.TLS.VersionMode = "explicit"
	config.TLS.Versions = "1.3"
	config.TLS.TLS13CipherSuiteMode = "explicit"
	config.TLS.TLS13CipherSuites = "TLS_AES_128_GCM_SHA256,TLS_CHACHA20_POLY1305_SHA256"
	config.TLS.TLS13CipherSuiteInitialized = true
	config.TLS.TLS13CipherSuiteSnapshot = true
	data, err := Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if !equalConfig(config, loaded) {
		t.Fatalf("TLS 1.3 suite selection changed across persistence:\n got: %#v\nwant: %#v", loaded.TLS, config.TLS)
	}
}

func TestDiscoveryRetainsGoTLS13SuitesAsLocalLimitCandidates(t *testing.T) {
	config := validConfig(DiscoveryOperation)
	config.TLS.VersionMode = "explicit"
	config.TLS.Versions = "1.2,1.3"
	config.TLS.TLS13CipherSuiteMode = "explicit"
	config.TLS.TLS13CipherSuites = "TLS_AES_128_GCM_SHA256"
	if err := config.Validate(); err != nil {
		t.Fatalf("discovery should retain valid but inexpressible Go choices for per-combination reporting: %v", err)
	}

	config.Operation = HTTPSOperation
	if err := config.Validate(); err == nil ||
		!strings.Contains(err.Error(), "Go crypto/tls cannot enforce an explicit TLS 1.3 cipher suite selection") {
		t.Fatalf("HTTPS config did not reject the inexpressible active selection: %v", err)
	}
}

func TestDiscoveryConfigurationRoundTrip(t *testing.T) {
	config := validConfig(DiscoveryOperation)
	config.DiscoveryVersions = "1.2,1.3"
	config.TLS.AllowLegacy = "yes"
	config.TLS.Minimum = "1.1"
	data, err := Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if !equalConfig(config, loaded) {
		t.Fatalf("configuration changed across round trip:\n got: %#v\nwant: %#v", loaded, config)
	}
}

func TestSignatureSchemeSelectionPersistsForBothOperationsAndBackends(t *testing.T) {
	for _, backend := range []httpscheck.Backend{httpscheck.BackendGo, httpscheck.BackendOpenSSL} {
		for _, operation := range []Operation{HTTPSOperation, DiscoveryOperation} {
			config := Config{
				FormatVersion: CurrentFormatVersion,
				Operation:     operation,
				Backend:       backend,
				URL:           "https://example.test/",
				TrustPolicy:   TrustSystem,
				TLS: TLSSettings{
					SignatureMode: "explicit", SignatureSchemes: "rsa_pss_rsae_sha256,ed25519",
					SignatureInitialized: true,
				},
				DiscoveryVersions: "1.2",
			}
			data, err := Marshal(config)
			if err != nil {
				t.Fatalf("%s/%s marshal: %v", backend, operation, err)
			}
			loaded, err := Unmarshal(data)
			if err != nil || loaded.Backend != backend || loaded.Operation != operation || loaded.TLS != config.TLS {
				t.Fatalf("%s/%s round trip = %+v, %v", backend, operation, loaded, err)
			}
		}
	}
}

func TestSignatureSchemeSelectionRejectsUnknownAndDuplicateNames(t *testing.T) {
	for _, selection := range []string{"unknown_scheme", "ed25519,ed25519", "none", "default"} {
		config := Config{
			FormatVersion: CurrentFormatVersion,
			Operation:     HTTPSOperation,
			URL:           "https://example.test/",
			TrustPolicy:   TrustSystem,
			TLS: TLSSettings{
				SignatureMode: "explicit", SignatureSchemes: selection,
				SignatureInitialized: true,
			},
		}
		if _, err := Marshal(config); err == nil || !strings.Contains(err.Error(), "signature scheme") {
			t.Fatalf("selection %q should be rejected: %v", selection, err)
		}
	}
}

func TestDefaultSignatureModeRetainsPriorExplicitSchemes(t *testing.T) {
	config := Config{
		FormatVersion: CurrentFormatVersion,
		Operation:     HTTPSOperation,
		URL:           "https://example.test/",
		TrustPolicy:   TrustSystem,
		TLS: TLSSettings{
			SignatureMode: "default", SignatureSchemes: "ed25519",
			SignatureInitialized: true,
		},
	}
	data, err := Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Unmarshal(data)
	if err != nil || loaded.TLS.SignatureMode != "default" || loaded.TLS.SignatureSchemes != "ed25519" {
		t.Fatalf("default mode lost its inactive explicit selection: %+v, %v", loaded.TLS, err)
	}
}

func TestDiscoveryConfigurationVersionValidation(t *testing.T) {
	tests := []struct {
		name     string
		versions string
		minimum  string
		maximum  string
		wantErr  string
	}{
		{name: "whitespace is accepted", versions: " 1.2 , 1.3 "},
		{name: "invalid token uses trimmed diagnostic", versions: "1.2,  invalid ", wantErr: `invalid discovery version "invalid"`},
		{name: "duplicate token uses trimmed diagnostic", versions: "1.2, 1.2 ", wantErr: `duplicate discovery version "1.2"`},
		{name: "empty selection remains a configuration error", wantErr: "discovery configuration must select at least one TLS version"},
		{name: "version outside range remains a configuration error", versions: "1.3", minimum: "1.2", maximum: "1.2", wantErr: "discovery version TLS 1.3 is outside the configured TLS range"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := validConfig(DiscoveryOperation)
			config.DiscoveryVersions = test.versions
			config.TLS.Minimum = test.minimum
			config.TLS.Maximum = test.maximum
			err := config.Validate()
			if test.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || err.Error() != test.wantErr {
				t.Fatalf("Validate() error = %v, want %q", err, test.wantErr)
			}
		})
	}
}

func TestKeyExchangeGroupsAreAnExactSet(t *testing.T) {
	for _, selection := range []string{
		"X25519,X25519",
		"X25519,CurveP256,X25519",
	} {
		config := validConfig(HTTPSOperation)
		config.TLS.Groups = selection
		if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Errorf("duplicate group selection %q was accepted or unclear: %v", selection, err)
		}
	}
}

func TestKeyExchangeGroupModeCannotDisagreeWithActiveSet(t *testing.T) {
	tests := []TLSSettings{
		{Groups: "X25519", GroupMode: "explicit", GroupSelections: "CurveP256"},
		{Groups: "CurveP256", GroupMode: "default", GroupSelections: "CurveP256"},
	}
	for _, settings := range tests {
		config := validConfig(HTTPSOperation)
		config.TLS = settings
		if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "key exchange group") {
			t.Errorf("inconsistent group settings were accepted: %+v; err=%v", settings, err)
		}
	}
}

func TestExplicitGroupSelectionLoadsWhenLocalPolicyDisallowsIt(t *testing.T) {
	config := validConfig(HTTPSOperation)
	config.TLS.Groups = "X25519"
	config.TLS.GroupMode = "explicit"
	config.TLS.GroupSelections = "X25519"
	data, err := Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GODEBUG", "tlskex=pq")
	loaded, err := Unmarshal(data)
	if err != nil || loaded.TLS.GroupSelections != "X25519" {
		t.Fatalf("local policy prevented retaining the explicit selection: %+v, %v", loaded.TLS, err)
	}
}

func TestSavedConfigurationCarriesCABytesWithoutSourceFile(t *testing.T) {
	ca := testCA(t)
	source := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(source, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	config := validConfig(HTTPSOperation)
	config.TrustPolicy = TrustCustomOnly
	config.AdditionalCAPEM, _ = os.ReadFile(source)
	destination := filepath.Join(t.TempDir(), "configuration.json")
	if err := Save(destination, config, false); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(destination)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded.AdditionalCAPEM, ca) {
		t.Fatal("loaded configuration did not retain the CA certificate bytes")
	}
}

func TestPrivateKeysAreRejected(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	config := validConfig(HTTPSOperation)
	config.TrustPolicy = TrustCustomOnly
	config.AdditionalCAPEM = pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	if _, err := Marshal(config); err == nil || !strings.Contains(err.Error(), "private key") {
		t.Fatalf("Marshal error = %v, want explicit private-key rejection", err)
	}
}

func TestInvalidConfigurationIsRejectedInsteadOfDefaulted(t *testing.T) {
	config := validConfig(HTTPSOperation)
	config.TLS.Minimum = "SSL"
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unmarshal(data); err == nil || !strings.Contains(err.Error(), "TLS version") {
		t.Fatalf("Unmarshal error = %v, want invalid TLS version error", err)
	}

	config = validConfig(HTTPSOperation)
	config.TLS.CipherSuites = "TLS_NOT_SUPPORTED"
	data, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unmarshal(data); err == nil || !strings.Contains(err.Error(), "cipher suite") {
		t.Fatalf("Unmarshal error = %v, want unsupported cipher suite error", err)
	}

	if _, err := Unmarshal([]byte(`{"format_version":1,"operation":"https","url":"https://example.test/","trust_policy":"system"}`)); err == nil || !strings.Contains(err.Error(), `missing required field "tls"`) {
		t.Fatalf("Unmarshal error = %v, want missing TLS settings error", err)
	}
}

func TestTLS13CipherSuiteSelectionValidation(t *testing.T) {
	tests := []struct {
		name        string
		backend     httpscheck.Backend
		versionMode string
		versions    string
		suiteMode   string
		suites      string
		wantErr     string
	}{
		{
			name: "default mode", backend: httpscheck.BackendGo,
			versionMode: "explicit", versions: "1.3", suiteMode: "default",
		},
		{
			name: "active Go selection is inexpressible", backend: httpscheck.BackendGo,
			versionMode: "explicit", versions: "1.3", suiteMode: "explicit",
			suites: "TLS_AES_128_GCM_SHA256", wantErr: "Go crypto/tls cannot enforce an explicit TLS 1.3 cipher suite selection",
		},
		{
			name: "inactive Go selection is retained", backend: httpscheck.BackendGo,
			versionMode: "explicit", versions: "1.2", suiteMode: "explicit",
			suites: "TLS_AES_128_GCM_SHA256",
		},
		{
			name: "OpenSSL selection is retained", backend: httpscheck.BackendOpenSSL,
			versionMode: "explicit", versions: "1.3", suiteMode: "explicit",
			suites: "TLS_AES_128_GCM_SHA256,TLS_CHACHA20_POLY1305_SHA256",
		},
		{
			name: "empty active selection", backend: httpscheck.BackendOpenSSL,
			versionMode: "explicit", versions: "1.3", suiteMode: "explicit", wantErr: "select at least one TLS 1.3 cipher suite",
		},
		{
			name: "inactive selection is retained", backend: httpscheck.BackendOpenSSL,
			versionMode: "explicit", versions: "1.2", suiteMode: "explicit",
			suites: "TLS_AES_128_GCM_SHA256",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := validConfig(HTTPSOperation)
			config.Backend = test.backend
			config.TLS.VersionMode = test.versionMode
			config.TLS.Versions = test.versions
			config.TLS.TLS13CipherSuiteMode = test.suiteMode
			config.TLS.TLS13CipherSuites = test.suites
			err := config.Validate()
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("Validate() error = %v, want substring %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestParseTLS13CipherSuites(t *testing.T) {
	suites, explicit, err := ParseTLS13CipherSuites("TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256")
	if err != nil || !explicit || len(suites) != 2 ||
		suites[0] != 0x1301 || suites[1] != 0x1303 {
		t.Fatalf("parsed TLS 1.3 cipher suites = %04x, explicit = %t, err = %v", suites, explicit, err)
	}

	for _, input := range []string{
		"TLS_AES_128_GCM_SHA256,TLS_AES_128_GCM_SHA256",
		"TLS_NOT_A_SUITE",
	} {
		if _, _, err := ParseTLS13CipherSuites(input); err == nil {
			t.Errorf("ParseTLS13CipherSuites(%q) accepted invalid input", input)
		}
	}
}

func TestConfigurationPreservesURLValidationDiagnostic(t *testing.T) {
	config := validConfig(HTTPSOperation)
	config.URL = "https://example.test:0/"
	if err := config.Validate(); err == nil || err.Error() != "URL port must be between 1 and 65535" {
		t.Fatalf("Validate() error = %v, want URL port validation diagnostic", err)
	}
}

func TestSaveRequiresOverwriteConfirmationAndSurfacesFilesystemErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "configuration.json")
	first := validConfig(HTTPSOperation)
	if err := Save(path, first, false); err != nil {
		t.Fatal(err)
	}
	second := validConfig(DiscoveryOperation)
	if err := Save(path, second, false); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("Save error = %v, want ErrAlreadyExists", err)
	}
	if err := Save(path, second, true); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Operation != DiscoveryOperation {
		t.Fatalf("operation after confirmed overwrite = %q, want discovery", loaded.Operation)
	}
	if err := Save(filepath.Join(t.TempDir(), "missing", "config.json"), first, false); err == nil {
		t.Fatal("Save succeeded with a missing destination directory")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("Load succeeded for a missing file")
	}
}

func validConfig(operation Operation) Config {
	discoveryVersions := ""
	if operation == DiscoveryOperation {
		discoveryVersions = "1.2,1.3"
	}
	return Config{
		FormatVersion:     CurrentFormatVersion,
		Operation:         operation,
		Backend:           httpscheck.BackendGo,
		URL:               "https://example.test/path?token=keep-me",
		TrustPolicy:       TrustSystem,
		TLS:               TLSSettings{},
		DiscoveryVersions: discoveryVersions,
	}
}

func testCA(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "portable test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func equalConfig(left, right Config) bool {
	return left.FormatVersion == right.FormatVersion &&
		left.Operation == right.Operation &&
		left.URL == right.URL &&
		left.TrustPolicy == right.TrustPolicy &&
		bytes.Equal(left.AdditionalCAPEM, right.AdditionalCAPEM) &&
		left.TLS == right.TLS &&
		left.DiscoveryVersions == right.DiscoveryVersions
}
