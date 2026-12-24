# Alternative TLS backends and CIRCL: dated findings

**Scope:** summaries of existing source/API research from 2026-12-15 and
2026-12-21. The inspected declarations and reports do not establish a
production-ready backend. This page makes no comparative recommendation or
backend selection. Immutable source documents are linked in the
[research index](README.md#source-provenance).

## Context from the historical application

The issue #36 research describes a Go client with HTTP transport, trust,
ALPN, cancellation, bounded response handling, and bounded TLS discovery. A
replacement would have to preserve those observable contracts, not only
complete a handshake. The historical Linux builds disabled CGO, so a native C
backend would also alter toolchain and packaging assumptions. The research
explicitly called out exact offers, signature semantics, behavior after
verification failures, HTTP integration, architectures, and stored
configuration as open questions.

## Implementations inspected in issue #36

| Project and inspected version | Source-level findings | Unverified integration questions |
|---|---|---|
| GnuTLS 3.8.14 | C APIs expose protocol, suite, group, and server-side handshake signature; priorities control protocol/group/signature/cipher categories. | Exact singleton suite selection across TLS versions, failure semantics, package versions, optional leancrypto, C integration and amd64/arm64 builds were not verified. |
| wolfSSL 5.9.6 | Headers declare version bounds, suite/group controls, group observation, and signature APIs; hybrid and pure ML-KEM identifiers appear in headers. | Build options affect availability; declarations do not establish compiled features, interoperability, certificate reporting, singleton behavior, target packages, or license fit. |
| s2n-tls 1.7.16 | C APIs expose version, cipher, group, and a handshake-signature string; `none` is possible where a handshake has no server signature. | Named policies couple preferences; independent exact per-category forcing was not established. PQ behavior depends on AWS-LC; certificate-key reporting, packaging, and native target behavior remained unverified. |
| Rustls 0.23.49 / rustls-ffi 0.15.8 | Rust exposes provider controls; inspected FFI surfaces some negotiated values, version/suite configuration, and certificate bytes. AWS-LC has PQ groups. | Inspected FFI did not establish individual group/signature setters or negotiated handshake-signature getter; certificate parsing, ABI/toolchain, trust, and application integration need work. This is an evidence gap, not proof no workaround exists. |

The issue #36 note's recommendation to prototype GnuTLS first and compare
wolfSSL if licensing permitted was explicitly planning guidance at that time.
It is historical and is not a pivot mandate. The details above are based on
the versions and API sources in that note, not a fresh retest.

## CIRCL and custom Go TLS integration

The 2026-12-15 CIRCL snapshot describes CIRCL v1.6.5 as cryptographic
primitives, not a TLS implementation. Importing it alone does not add KEM
groups or TLS signature schemes to Go. The note points to Cloudflare's Go fork
as evidence that TLS handshake glue is needed, while treating its experimental
groups/signatures as historical examples rather than current stock-Go
interoperability.

That snapshot recommended the standard Go TLS stack for its then-scoped first
release because Go 1.27.5 already supported named hybrid groups and pure
ML-DSA. This was dated planning advice, not a current backend decision. Its
claims about algorithms are version-relative and do not prove peer deployment,
hybrid/composite certificate support, or that CIRCL is a TLS backend.

## Existing interoperability evidence

The project has distinct recorded Go-client outcomes:

- The pinned [issue #65 source-test record](../evidence/issue-65-pqc-interoperability.md)
  reports successful Go-to-OpenSSL/OQS hybrid and pure ML-KEM exchanges using
  ECDSA certificates; it separately reports Go X.509 ML-DSA chain validation
  and Go-to-Rustls ML-DSA TLS authentication.
- That same record says the historical native OpenSSL backend rejected
  explicit PQ groups/signatures locally. The Go-client successes do not imply
  OpenSSL-backend parity.
- The [issue #14 history](../evidence/issue-14-pqc-interoperability.md)
  records an unsuccessful OpenSSL ML-DSA attempt followed by a distinct
  successful Rustls peer test. Do not collapse the results or invent a cause.

These are narrowly scoped source-level peer tests at their recorded versions;
they are not a full native release matrix or comparative backend evaluation.
The [release matrix](../evidence/issue-67-release-matrix.md) retains the
target-specific gates.

## Cross-cutting unknowns preserved from the research

Across candidates, the original notes leave actual TLS 1.2/1.3 singleton
selection, signature semantics, absent values, resumption and failure paths,
verification policy, SNI/ALPN/HTTP2, cancellation, bounds, native dependencies,
and amd64/arm64 builds for controlled validation. A group name does not imply
a universal key size; a failed probe is not automatically server rejection;
and a TLS handshake is not evidence that HTTP integration or artifact
distribution works.

The full source/API links and dates are in the [provenance table](README.md#source-provenance).
This summary adds no new comparison, test, or selection.
