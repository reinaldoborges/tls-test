# Issue #18: first-release validation

**Decision: release is not verified.** Native Linux ARM64 workflow and
host-binary execution remain unmet. Do not close #18 on the evidence below.

**Run:** 2026-12-16 UTC; source base `integration/issue-9` at
`a84e36720e1762a2603af7a15055e81a7765b28e`. The #18 dependencies #14, #16 and
#17 were closed; no open blockers were listed. The host was Linux x86-64;
Docker client/server 29.10.0 reported x86-64. The available Docker context and
builder were local amd64, and the repository runner listing exposed no native
ARM64 runner. No accessible native ARM64 host was identified; this is not a
claim that none exists elsewhere.

## Checks and observations

| Gate | Result |
|---|---|
| `./scripts/test.sh` | Passed on x86-64 using the pinned Docker toolchain. Existing controlled local tests cover HTTPS, discovery, failure, report privacy and configuration persistence. |
| `./scripts/build.sh` | Passed; produced `bin/tls-test-linux-amd64` and `bin/tls-test-linux-arm64`. SHA-256 respectively `b9c30cf161528ac9783d2c57b02ce94ca303e82ac1975b0c06b1514ac3ebf4ac` and `48012c62d4bd99f0000d5b8a88f97a9204d74e2bbbcfaf131d41e568510827d0`. Hashes identify this run, not a reproducibility guarantee. |
| Toolchain and inputs | The Go image is pinned to `golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f`. Scripts enforce `go1.27.5`, `GOTOOLCHAIN=local`, `GOSUMDB=sum.golang.org`, and `-mod=readonly`. `go.mod`, `go.sum`, and the Rust peer's `Cargo.lock` are versioned; `./scripts/with-go.sh go mod verify` passed. With caller `GOTOOLCHAIN=auto`, the wrapper still exposed `local`; a scratch module requiring Go 1.99 failed instead of switching toolchains. |
| Direct x86-64 host execution | Passed without Docker: the produced amd64 binary ran in a pseudo-terminal against a self-signed loopback TLS server. Startup sent no request. With the explicit unverified setting, one GET returned 200. Its default export masked the query and response-header values and omitted the body. |
| Direct x86-64 discovery and failure | Passed against the same controlled peer: TLS 1.2 and 1.3 discovery were accepted, sent no HTTP request, and the export masked the query. A subsequent default-trust HTTPS attempt rejected the self-signed certificate before HTTP; the failure export masked the query. The test server and all generated data were local and temporary. |
| Independent PQC peer | Passed again with `./scripts/interop-test.sh`: OpenSSL/OQS negotiated `X25519MLKEM768` and `MLKEM1024`, Go and OpenSSL separately validated an ML-DSA-65 chain, and a Rustls/AWS-LC peer completed trusted ML-DSA TLS authentication. See [#14 evidence](issue-14-pqc-interoperability.md), including the earlier OpenSSL failure and exact peer versions. |
| Native ARM64 | **Not run.** Cross-compiling the ARM64 binary does not execute it, and emulation is not native host validation. |

No public live TLS endpoint was probed. Docker image and locked dependency
downloads are possible during these commands.

## Remaining release gate

On an actual Linux ARM64 host, run the pinned Docker test and build scripts,
execute the resulting ARM64 binary **directly on the host without Docker**, and
repeat and record controlled HTTPS, discovery, failure and privacy workflows
at the same scope as the x86-64 checks and the suite in #9. Confirm the
independent-peer evidence remains passing and reassess every #9 and #18 gate
before declaring a release verified. Do not substitute cross-compilation, QEMU,
or Docker emulation for native ARM64 execution.
