# CIRCL and post-quantum TLS: first-release feasibility

**Research snapshot: 2026-12-15.** Version statements below are pinned to the releases/source cited; ecosystem and deployment support can change.

## Recommendation

For a first TLS-test release, use the Go standard library's `crypto/tls` as the implementation under test. On Go 1.27.5, it already supports the three TLS 1.3 ECDHE/ML-KEM hybrid groups defined in the current IETF working-group draft, enabled by default, and pure ML-DSA handshake signatures. Record the negotiated group and peer certificate details, and make any forced group test explicit. Do not add CIRCL as a TLS stack: it supplies primitives, not TLS protocol implementation. Defer custom TLS forks, experimental/composite certificate signatures, and OQS integrations unless a concrete requirement cannot be covered by standard Go.

## What CIRCL provides

Cloudflare describes CIRCL as a collection of Go cryptographic primitives for experimental deployment, not as a TLS implementation. The v1.6.5 release documentation lists ML-KEM, ML-DSA, and SLH-DSA primitives; the release page identifies v1.6.5 as the latest release observed on the research date. Importing CIRCL does not by itself add a KEM group or signature scheme to `crypto/tls`. CIRCL explicitly points to Cloudflare's Go fork as an example of native TLS integration, and cautions that parts of the library are experimental and not every package is constant-time. ([CIRCL README, v1.6.5](https://github.com/cloudflare/circl/blob/v1.6.5/README.md); [v1.6.5 release](https://github.com/cloudflare/circl/releases/tag/v1.6.5))

## Current standard Go support

Go's release history lists Go 1.27.5, released 2026-12-08, as the latest Go 1.27 patch on this snapshot. In that tag, `crypto/tls` defines `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`; its default-curve logic enables these hybrid groups unless disabled by `GODEBUG`. The TLS 1.3 group identifiers match those in the IETF TLS hybrid draft. ([Go release history](https://go.dev/doc/devel/release); [Go 1.27.5 `common.go`](https://github.com/golang/go/blob/go1.27.5/src/crypto/tls/common.go); [Go 1.27.5 `defaults.go`](https://github.com/golang/go/blob/go1.27.5/src/crypto/tls/defaults.go); [IETF draft](https://github.com/tlswg/tls-ecdhe-mlkem/blob/main/draft-ietf-tls-ecdhe-mlkem.md))

The same Go source advertises ML-DSA-44, ML-DSA-65, and ML-DSA-87; `crypto/tls` handles ML-DSA `CertificateVerify` signatures and `crypto/x509` contains ML-DSA certificate-key/signature support. These are **pure ML-DSA**, not a combined classical-plus-PQ certificate or handshake signature. Keep the concepts separate: a hybrid key exchange does not say which signature authenticated the handshake, nor whether the X.509 chain uses PQ signatures. The standard library source lists ML-DSA as its PQ TLS signature scheme; it does not provide a general composite/hybrid signature interface. ([Go 1.27.5 TLS defaults](https://github.com/golang/go/blob/go1.27.5/src/crypto/tls/defaults.go); [TLS handshake signature code](https://github.com/golang/go/blob/go1.27.5/src/crypto/tls/auth.go); [X.509 implementation](https://github.com/golang/go/blob/go1.27.5/src/crypto/x509/x509.go))

`tls.ConnectionState` exposes the negotiated TLS version, cipher suite, and `CurveID`; these support reporting what one successful handshake negotiated, not enumerating every group a server might support. Go's configured curve list is an allowed set, while its internal preference order chooses among mutually supported groups. ([Go 1.27.5 `common.go`](https://github.com/golang/go/blob/go1.27.5/src/crypto/tls/common.go))

## Alternatives and certificate-signature prospects

- **Cloudflare Go fork + CIRCL:** This demonstrates that integrating a new key exchange requires TLS-handshake glue, not just importing a KEM. A pinned fork snapshot implements `X25519MLKEM768` and older Kyber draft groups in TLS code; its signature glue registers experimental EdDilithium schemes. This is evidence of a possible custom integration, not evidence that the old draft groups or EdDilithium schemes are current, standardized, or interoperable with stock Go. The fork should not be the first-release default when stock Go already has the standardized ML-KEM hybrid groups. ([fork KEM glue at pinned commit](https://github.com/cloudflare/go/blob/37bc41c6ff79507200a315b72834fce6ca427a7e/src/crypto/tls/cfkem.go); [fork signature glue](https://github.com/cloudflare/go/blob/37bc41c6ff79507200a315b72834fce6ca427a7e/src/crypto/tls/tls_cf.go))
- **OpenSSL + OQS provider:** For broader PQC experiments outside the Go product path, the OQS provider documents TLS 1.3 KEM/hybrid key establishment and PQC/hybrid X.509 and signature operations. Its listed algorithm set is configurable and only a subset is enabled for TLS, so availability must be checked in the actual build. This is a separate OpenSSL-based diagnostic stack, with more deployment/build complexity and non-identical behavior to Go; treat experimental algorithms as exploratory rather than a production compatibility promise. ([OQS provider 0.12.0 README](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/README.md); [OQS provider 0.12.0 release](https://github.com/open-quantum-safe/oqs-provider/releases/tag/0.12.0))

The IETF TLS hybrid draft defines `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`. For example, it specifies a 1,216-byte X25519MLKEM768 client key share and a 1,120-byte server share—relevant to handshake sizing and middlebox behavior. The matching identifiers in Go and other implementations indicate a route to interoperability, **not proof that any particular client/server pair interoperates**. No live cross-implementation test was performed for this research. The document is cited as an IETF working-group draft; do not describe draft publication as a final RFC. ([IETF TLS hybrid draft](https://github.com/tlswg/tls-ecdhe-mlkem/blob/main/draft-ietf-tls-ecdhe-mlkem.md))

For certificate signatures, distinguish (1) the key and signature used in TLS `CertificateVerify`, and (2) signatures that certify each certificate in the X.509 chain. Go's pure ML-DSA support is useful to test where peers and trust chains support it, but it does not make hybrid/composite certificates broadly deployable. OQS can prototype more combinations, but its provider is not a drop-in Go TLS capability and no interoperability or broad PKI compatibility is established here.

## First-release scope

1. Keep standard Go `crypto/tls`; capture negotiated TLS version, cipher suite, group, certificate chain/verification result, and peer identity.
2. Report observed hybrid negotiation distinctly from certificate signature type; do not infer one from the other or claim exhaustive server capability based on one handshake.
3. Keep certificate verification enabled. Treat explicit group-by-group probing as an authorized test mode, and report a failed forced-group handshake as a result rather than silently weakening verification or falling back.
4. Defer custom CIRCL TLS integration and PQ/hybrid certificate-signature testing until a specific need, target ecosystem, and interoperability matrix justify their maintenance and security-review cost.

## Primary references

- [Go 1.27.5 release history and Go 1.27.5 source](https://go.dev/doc/devel/release)
- [Cloudflare CIRCL v1.6.5 README and release](https://github.com/cloudflare/circl/releases/tag/v1.6.5)
- [IETF TLS ECDHE-ML-KEM working-group draft](https://github.com/tlswg/tls-ecdhe-mlkem)
- [Cloudflare Go fork TLS integration, pinned commit](https://github.com/cloudflare/go/tree/37bc41c6ff79507200a315b72834fce6ca427a7e/src/crypto/tls)
- [Open Quantum Safe OQS provider 0.12.0](https://github.com/open-quantum-safe/oqs-provider/releases/tag/0.12.0)
