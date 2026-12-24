# Go standard-library TLS: dated findings

**Scope:** research checked 2026-12-15 and 2026-12-22, pinned to Go 1.27.5.
These are version-specific API/source findings, not claims about every Go
release, vendor build, runtime policy, or the backend-free pivot. The complete
source records and commit hashes are in the [research index](README.md#source-provenance).

## What one connection can establish

For a completed HTTPS response, Go 1.27.5 `net/http` exposes TLS state for the
connection that carried it. The API reports the negotiated protocol, cipher
suite, key-exchange group, ALPN, SNI, handshake completion, and resumption
status. These are observations of one connection, not a server's complete
capability set. HTTP connection reuse, HTTP/2 multiplexing, and resumption can
mean a request did not perform a fresh handshake.

`CurveID` identifies the exchange group, not a measured key size. A zero value
can mean legacy RSA key exchange; it must not be turned into a fictional group.
Hybrid groups should be reported by name and components, not by adding
parameter-set numbers or inventing one aggregate bit size.

Go's public `ConnectionState` does **not** expose the peer's handshake
signature scheme. A signature-scheme constant or certificate signature is not
evidence of the actual handshake signature. Keep separate:

- the TLS `CertificateVerify` handshake signature;
- the certificate's issuer signature; and
- the certificate's public-key algorithm and properties.

Peer-sent certificates and locally verified chains are distinct. A peer
certificate may be parsed even when verification fails; an OCSP staple being
present is not proof of revocation validation. Resumption and failed handshakes
can leave observations unavailable. Preserve the reason or unavailable state;
do not infer support or rejection from missing data.

## Controls and probing limitations

In the inspected Go 1.27.5 API:

- `MinVersion` / `MaxVersion` can constrain protocol versions. TLS 1.0/1.1
  require explicit legacy use and remain subject to local policy and available
  algorithms; setting bounds does not implement SSLv2 or SSLv3.
- `CipherSuites` applies to implemented TLS 1.0–1.2 suites. Order is ignored;
  TLS 1.3 suite selection is not exposed through this API.
- `CurvePreferences` is a set of implemented exchange groups, not a preference
  ordering. A singleton can constrain a group in supported cases, but a
  TLS 1.2 RSA key-exchange suite has no group.
- FIPS mode, `GODEBUG`, Go version, distribution patches, and local security
  policy can change or filter the effective offer.

A fresh, constrained handshake can establish that combination under the
recorded conditions. Timeout, alert, verification failure, proxy/rate-limit
effects, server policy, and unsupported local algorithms are not general proof
that a remote server lacks a capability. A bounded probe is not exhaustive
inventory.

## Version-relative PQ observations

The 2026-12-15 snapshot described Go 1.27.5. It records hybrid
`X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024` group support,
and pure `MLKEM1024` when explicitly enabled. Go 1.27 also added ML-DSA
certificate and TLS 1.3 handshake-signature support. These are version-specific
source findings, not proof of peer deployment, an arbitrary hybrid signature
scheme, or current behavior in an unspecified build. Key exchange and
authentication remain separate facts.

The research records release changes relative to earlier Go versions: Go 1.24
changed hybrid defaults and made group preferences a set; Go 1.25 added public
`CurveID`; Go 1.26 added hybrid groups; Go 1.27 added the above pure-PQ
capabilities and removed several older `GODEBUG` switches. Do not carry old
switch advice forward without checking its release scope.

## Existing project evidence (not a general guarantee)

The pinned [issue #65 record](../evidence/issue-65-pqc-interoperability.md)
reports focused source-level Go-client tests against independent peers:
hybrid and pure ML-KEM key exchange with ECDSA certificates, standalone
ML-DSA chain validation, and Go-to-Rustls ML-DSA TLS authentication. It also
reports explicit unsupported PQ selections rejected locally by the historical
OpenSSL backend. These are distinct test paths and do not establish PQ support
in that OpenSSL backend. The run is not a native Ubuntu/Omarchy/ARM64 release
matrix.

The earlier CIRCL note recommended standard Go TLS for a first release and
deferred adding CIRCL as a TLS stack. That was a dated planning recommendation,
not a selection for the current pivot. CIRCL supplies cryptographic primitives,
not a TLS protocol implementation.

## Provenance

See the index for immutable snapshots of [Go capabilities](README.md#source-provenance),
[Go observability](README.md#source-provenance), and [CIRCL](README.md#source-provenance).
The versioned API/source references are embedded in those records; no new
external capability comparison was performed for this summary.
