# TLS research index

This index consolidates existing research and evidence; it does not add
comparative research, select a backend, or make version-relative observations
into current runtime guarantees. Read the [historical record](../history.md)
and [TUI workflow specification](../tui-workflow.md) alongside these
summaries.

## Subject summaries

| Subject | Summary | Snapshot and evidence type |
|---|---|---|
| Go standard-library TLS | [Go TLS capabilities](go-tls.md) | Go 1.27.5; API/source research dated 2026-12-15 and 2026-12-22, plus separately labeled project test evidence. |
| OpenSSL | [OpenSSL TLS integration](openssl.md) | OpenSSL 3.5 API research and distribution-package snapshots dated 2026-12-22; prototypes and project tests are distinguished from API claims. |
| Other implementations and primitives | [Alternative backend research](alternative-backends.md) | Research snapshots dated 2026-12-15 and 2026-12-21; source/API inspection, existing interop evidence, and unverified integration questions. |

These are summaries, not substitutes for the original research notes or
evidence. Each subject page links its relevant immutable source snapshot.
Research recommendations are historical statements, not mandates for the
backend-free pivot.

## Source provenance

The following links pin the source documents to commits rather than moving
research branch names. Branches may later move or disappear; the summaries
remain useful if that happens.

| Source | Immutable record | Provenance |
|---|---|---|
| Go capabilities | [go-tls-capabilities.md at `a2fa0bb`](https://github.com/reinaldoborges/tls-test/blob/a2fa0bb239124618d0314d50b9c76a382c3fc80a/docs/research/go-tls-capabilities.md) | `research/go-tls-capabilities`; research checked 2026-12-15; Go 1.27.5, API/source analysis, no public endpoint probes. |
| Go observability | [issue-37-go-tls-observability.md at `ad0ccc5`](https://github.com/reinaldoborges/tls-test/blob/ad0ccc564bdee57e36360eafb4b097d5047e4dd5/docs/evidence/issue-37-go-tls-observability.md) | `research/go-tls-observability-37`; 2026-12-22; Go 1.27.5 API/source analysis, not an implementation. |
| Alternative backends | [issue-36-alternative-tls-backends.md at `0f0e15b`](https://github.com/reinaldoborges/tls-test/blob/0f0e15b342799cda7b909192c228e4bc1ebab938/docs/evidence/issue-36-alternative-tls-backends.md) | `research/alternative-tls-backends-36`; 2026-12-21; source/API research, not a benchmark, security assessment, implementation, or backend decision. |
| OpenSSL integration | [issue-38-openssl-tls-integration.md at `e8f58b3`](https://github.com/reinaldoborges/tls-test/blob/e8f58b3f4dd79dc8b13835b583f65c5739de0f9c/docs/evidence/issue-38-openssl-tls-integration.md) | `research/openssl-tls-integration-38`; 2026-12-22; OpenSSL 3.5 API research unless otherwise specified; no new interoperability test. |
| OpenSSL target availability | [issue-45-openssl-target-availability.md at `ff4fef6`](https://github.com/reinaldoborges/tls-test/blob/ff4fef600edd6261e5c030412d961da13521d423/docs/evidence/issue-45-openssl-target-availability.md) | `research/openssl-target-availability-45`; 2026-12-22 package/header snapshot. Package listings are not native integration tests. |
| CIRCL and PQ TLS | [circl-pqc-tls.md at `78b0d40`](https://github.com/reinaldoborges/tls-test/blob/78b0d40c61eceb5ddc3f382afbd53b7c74cfb493/research/circl-pqc-tls.md) | `research/circl-pqc`; 2026-12-15 snapshot and Go 1.27.5 analysis; includes a then-current recommendation that is historical. |
| Exact-offer prototype | [prototype README at `df0fd25`](https://github.com/reinaldoborges/tls-test/blob/df0fd25b5502552a1f650664c7424ed6e897ad03/prototypes/openssl-exact-offer/README.md) | `prototype/openssl-exact-offer-91`; loopback ClientHello comparison only, not the application or a completed TLS/HTTP exchange. |

## Project evidence

- The [TUI acceptance record](../evidence/issue-88-tui-acceptance.md) is
  historical production evidence for its pre-pivot implementation; see the
  [pinned record and scope notes](../history.md#historical-tui-acceptance).
- [Issue #65 PQ interoperability evidence](../evidence/issue-65-pqc-interoperability.md)
  records a focused Go-client source test. Its narrow “release gate passed”
  wording is not an artifact/target release approval.
- [Issue #67 release matrix](../evidence/issue-67-release-matrix.md) remains
  authoritative for target-specific gates; it records all three artifacts as
  blocked. See the [dated gate history](../history.md#release-gates).
- Earlier [issue #14 PQ interoperability evidence](../evidence/issue-14-pqc-interoperability.md)
  records separate successes and a failed OpenSSL ML-DSA attempt. Do not merge
  these into one claim or infer an unrecorded cause.
