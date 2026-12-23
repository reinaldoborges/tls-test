package httpscheck

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestKeyExchangeRestrictionAndObservation(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}
	server.StartTLS()
	defer server.Close()
	config := Config{URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server), TLS: TLSOptions{
		Groups: []tls.CurveID{tls.CurveP256},
	}}
	result := NewService().Run(context.Background(), config)
	if result.Failure == nil || result.Failure.Stage != StageTLS {
		t.Fatalf("disjoint groups must fail: %+v", result)
	}
	config.TLS.Groups = []tls.CurveID{tls.X25519}
	result = NewService().Run(context.Background(), config)
	if result.Failure != nil || !result.TLS.NegotiatedGroup.Available || result.TLS.NegotiatedGroup.Value != "X25519" ||
		result.TLS.ExchangeClass != "classical" {
		t.Fatalf("matching group and classification: %+v", result)
	}
}

func TestKeyExchangeGroupValidation(t *testing.T) {
	tests := []struct {
		options TLSOptions
		message string
	}{
		{TLSOptions{Groups: []tls.CurveID{}}, "empty"},
		{TLSOptions{Groups: []tls.CurveID{0xffff}}, "unsupported"},
		{TLSOptions{Groups: []tls.CurveID{tls.X25519, tls.X25519}}, "duplicate"},
		{TLSOptions{Groups: []tls.CurveID{tls.MLKEM1024}, MaxVersion: tls.VersionTLS12}, "TLS 1.3"},
		{TLSOptions{Groups: []tls.CurveID{tls.X25519MLKEM768}, DisableHybrid: true}, "conflicts"},
		{TLSOptions{Groups: []tls.CurveID{tls.X25519}, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}, "conflicts"},
	}
	for _, tt := range tests {
		result := NewService().Run(context.Background(), Config{URL: "https://127.0.0.1:1", TLS: tt.options})
		if result.Failure == nil || result.Failure.Stage != StageInput || !strings.Contains(result.Failure.Message, tt.message) {
			t.Errorf("%+v: expected input failure containing %q: %+v", tt.options, tt.message, result.Failure)
		}
	}
}

func TestPostQuantumGroupNegotiation(t *testing.T) {
	for _, tt := range []struct {
		group      tls.CurveID
		class      string
		components string
		details    string
	}{
		{tls.X25519MLKEM768, "hybrid", "X25519, ML-KEM-768", "X25519 (255-bit field); ML-KEM-768 (parameter set)"},
		{tls.SecP256r1MLKEM768, "hybrid", "P-256, ML-KEM-768", "P-256 (256-bit curve); ML-KEM-768 (parameter set)"},
		{tls.SecP384r1MLKEM1024, "hybrid", "P-384, ML-KEM-1024", "P-384 (384-bit curve); ML-KEM-1024 (parameter set)"},
		{tls.MLKEM1024, "pure-PQC", "ML-KEM-1024", "ML-KEM-1024 (parameter set)"},
	} {
		t.Run(tt.group.String(), func(t *testing.T) {
			peer := make(chan tls.ConnectionState, 1)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				peer <- *r.TLS
			}))
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tt.group}}
			server.StartTLS()
			defer server.Close()
			result := NewService().Run(context.Background(), Config{URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server), TLS: TLSOptions{Groups: []tls.CurveID{tt.group}}})
			if result.Failure != nil || result.TLS.NegotiatedGroup.Value != tt.group.String() ||
				result.TLS.ExchangeClass != tt.class || strings.Join(result.TLS.ExchangeComponents, ", ") != tt.components {
				t.Fatalf("unexpected exchange: %+v", result)
			}
			state := <-peer
			if state.CurveID != tt.group || result.TLS.GroupDetails.State != ObservationNegotiated || result.TLS.GroupDetails.Value != tt.details {
				t.Fatalf("peer group %s; report details %+v", state.CurveID, result.TLS.GroupDetails)
			}
		})
	}
}

func TestRSAExchangeCannotBypassGroupRestrictions(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}
	server.StartTLS()
	defer server.Close()
	config := Config{URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server), TLS: TLSOptions{
		MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}, AllowLegacy: true,
	}}
	result := NewService().Run(context.Background(), config)
	if result.Failure != nil || result.TLS.NegotiatedGroup.Available ||
		result.TLS.NegotiatedGroup.State != ObservationInapplicable || result.TLS.ExchangeClass != "RSA key exchange" ||
		result.TLS.GroupDetails.State != ObservationInapplicable ||
		!strings.Contains(result.TLS.NegotiatedGroup.Reason, "no negotiated group") {
		t.Fatalf("RSA exchange: %+v", result)
	}
	t.Setenv("GODEBUG", "tlsrsakex=1")
	config.TLS.CipherSuites = nil
	config.TLS.DisableHybrid = true
	result = NewService().Run(context.Background(), config)
	if result.Failure == nil || result.Failure.Stage != StageTLS {
		t.Fatalf("restricted group bypassed by RSA: %+v", result)
	}
}

func TestMLDSACertificateWithHybridExchange(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Skipf("ML-DSA locally unavailable: %v", err)
	}

	template := &x509.Certificate{
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:        true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	server.StartTLS()
	defer server.Close()
	result := NewService().Run(context.Background(), Config{
		URL: server.URL, AdditionalCAPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		TLS: TLSOptions{Groups: []tls.CurveID{tls.X25519MLKEM768}},
	})
	if result.Failure != nil || result.Verification.Status != StatusSucceeded || result.TLS.ExchangeClass != "hybrid" ||
		len(result.TLS.PeerCertificates) != 1 || !strings.Contains(result.TLS.PeerCertificates[0].PublicKey, "ML-DSA") ||
		result.TLS.HandshakeSignature.Available {
		t.Fatalf("ML-DSA certificate with hybrid exchange: %+v", result)
	}
}

func TestDisabledHybridAndLocalPolicy(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	server.StartTLS()
	defer server.Close()
	config := Config{URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server), TLS: TLSOptions{DisableHybrid: true}}
	result := NewService().Run(context.Background(), config)
	if result.Failure == nil || result.Failure.Stage != StageTLS {
		t.Fatalf("disabled hybrid exchange must not negotiate: %+v", result)
	}
	t.Setenv("GODEBUG", "tlskex=pq")
	result = NewService().Run(context.Background(), config)
	if result.Failure == nil || result.Failure.Stage != StageInput || !strings.Contains(result.Failure.Message, "local") {
		t.Fatalf("local restriction must not be silently ignored: %+v", result)
	}
}

func TestAllowedGroupCanBeNegotiatedAfterHelloRetryRequest(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	capture := &clientHelloCaptureListener{Listener: server.Listener}
	server.Listener = capture
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
	server.StartTLS()
	defer server.Close()

	result := NewService().Run(context.Background(), Config{
		URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server),
		TLS: TLSOptions{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			Groups: []tls.CurveID{tls.X25519, tls.CurveP256},
		},
	})
	if result.Failure != nil || result.TLS.NegotiatedGroup.Value != tls.CurveP256.String() {
		t.Fatalf("allowed but initially unshared P-256 group was not negotiated: %+v", result)
	}
	supported, shares, err := capture.clientHelloGroups()
	if err != nil {
		t.Fatal(err)
	}
	if !equalCurveIDs(supported, []tls.CurveID{tls.X25519, tls.CurveP256}) {
		t.Fatalf("supported_groups offer = %v, want the exact allowed set", supported)
	}
	if containsCurve(shares, tls.CurveP256) {
		t.Fatalf("P-256 was already shared in the initial ClientHello: %v", shares)
	}
}

func TestDiscoveryNegotiatesTheRequestedKeyExchangeGroup(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
	server.StartTLS()
	defer server.Close()
	result := NewService().Discover(context.Background(), DiscoveryConfig{
		Config: Config{URL: server.URL, SkipVerification: true, TLS: TLSOptions{
			Groups: []tls.CurveID{tls.CurveP256},
		}},
		Versions: []uint16{tls.VersionTLS13},
	})
	if len(result.Observations) != 1 {
		t.Fatalf("discovery did not make exactly one group attempt: %+v", result)
	}
	observation := result.Observations[0]
	if observation.Outcome != DiscoveryAccepted ||
		observation.Actual.NegotiatedGroup.Value != tls.CurveP256.String() {
		t.Fatalf("discovery did not negotiate the requested group: %+v", observation)
	}
}

type clientHelloCaptureListener struct {
	net.Listener
	mu   sync.Mutex
	conn *clientHelloCaptureConn
}

func (l *clientHelloCaptureListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	captured := &clientHelloCaptureConn{Conn: conn}
	l.mu.Lock()
	l.conn = captured
	l.mu.Unlock()
	return captured, nil
}

type clientHelloCaptureConn struct {
	net.Conn
	mu      sync.Mutex
	inbound bytes.Buffer
}

func (c *clientHelloCaptureConn) Read(buffer []byte) (int, error) {
	n, err := c.Conn.Read(buffer)
	if n > 0 {
		c.mu.Lock()
		_, _ = c.inbound.Write(buffer[:n])
		c.mu.Unlock()
	}
	return n, err
}

func (l *clientHelloCaptureListener) clientHelloGroups() ([]tls.CurveID, []tls.CurveID, error) {
	l.mu.Lock()
	conn := l.conn
	l.mu.Unlock()
	if conn == nil {
		return nil, nil, io.ErrUnexpectedEOF
	}
	conn.mu.Lock()
	wire := append([]byte(nil), conn.inbound.Bytes()...)
	conn.mu.Unlock()

	var handshake bytes.Buffer
	for len(wire) >= 5 {
		recordLength := int(binary.BigEndian.Uint16(wire[3:5]))
		if len(wire) < 5+recordLength {
			break
		}
		if wire[0] == 22 {
			_, _ = handshake.Write(wire[5 : 5+recordLength])
		}
		wire = wire[5+recordLength:]
	}
	message := handshake.Bytes()
	if len(message) < 4 || message[0] != 1 {
		return nil, nil, io.ErrUnexpectedEOF
	}
	bodyLength := int(message[1])<<16 | int(message[2])<<8 | int(message[3])
	if len(message) < 4+bodyLength {
		return nil, nil, io.ErrUnexpectedEOF
	}
	body := message[4 : 4+bodyLength]
	offset := 34
	if len(body) < offset+1 {
		return nil, nil, io.ErrUnexpectedEOF
	}
	sessionLength := int(body[offset])
	offset += 1 + sessionLength
	if len(body) < offset+2 {
		return nil, nil, io.ErrUnexpectedEOF
	}
	cipherLength := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2 + cipherLength
	if len(body) < offset+1 {
		return nil, nil, io.ErrUnexpectedEOF
	}
	compressionLength := int(body[offset])
	offset += 1 + compressionLength
	if len(body) < offset+2 {
		return nil, nil, io.ErrUnexpectedEOF
	}
	extensionsLength := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2
	end := offset + extensionsLength
	if len(body) < end {
		return nil, nil, io.ErrUnexpectedEOF
	}
	var supported, shares []tls.CurveID
	for offset+4 <= end {
		extensionType := binary.BigEndian.Uint16(body[offset : offset+2])
		length := int(binary.BigEndian.Uint16(body[offset+2 : offset+4]))
		offset += 4
		if offset+length > end {
			return nil, nil, io.ErrUnexpectedEOF
		}
		extension := body[offset : offset+length]
		switch extensionType {
		case 10:
			if len(extension) < 2 {
				return nil, nil, io.ErrUnexpectedEOF
			}
			for index := 2; index+1 < len(extension); index += 2 {
				supported = append(supported, tls.CurveID(binary.BigEndian.Uint16(extension[index:index+2])))
			}
		case 51:
			if len(extension) < 2 {
				return nil, nil, io.ErrUnexpectedEOF
			}
			for index := 2; index+3 < len(extension); {
				group := tls.CurveID(binary.BigEndian.Uint16(extension[index : index+2]))
				keyLength := int(binary.BigEndian.Uint16(extension[index+2 : index+4]))
				index += 4
				if index+keyLength > len(extension) {
					return nil, nil, io.ErrUnexpectedEOF
				}
				shares = append(shares, group)
				index += keyLength
			}
		}
		offset += length
	}
	return supported, shares, nil
}

func equalCurveIDs(got, want []tls.CurveID) bool {
	if len(got) != len(want) {
		return false
	}
	for index := range got {
		if got[index] != want[index] {
			return false
		}
	}
	return true
}

func containsCurve(groups []tls.CurveID, wanted tls.CurveID) bool {
	for _, group := range groups {
		if group == wanted {
			return true
		}
	}
	return false
}
