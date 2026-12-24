# Exact-offer feasibility probe (throwaway)

This prototype compares parsed TLS ClientHello fields generated using libssl's
memory BIO with a separate OpenSSL CLI connection to a loopback recording
peer. The peer closes without completing a TLS handshake. It does not execute
the application, check certificates, send HTTP, enforce fail-closed behavior,
or validate any release artifact. No host configuration is changed.

The captured JSON includes raw records, independently decoded fields,
requested values, setter outcomes and local runtime details. The HTML report
is a standalone viewer of those recorded observations.

## Reproduce from the repository root

Requires Go, a C compiler, OpenSSL 3.5 development headers and libraries,
`openssl`, `pkg-config`, and `ldd`. Results depend on local OpenSSL policy and
providers.

```sh
mkdir -p .tmp/issue-91-exact-offer/gotmp .tmp/issue-91-exact-offer/gocache
PROTOTYPE_DIR="$PWD/prototypes/openssl-exact-offer" \
TMPDIR="$PWD/.tmp/issue-91-exact-offer/gotmp" \
GOCACHE="$PWD/.tmp/issue-91-exact-offer/gocache" \
go run prototypes/openssl-exact-offer/probe.go
```

Open `prototypes/openssl-exact-offer/report.html` or inspect `results.json`.
Rerunning changes those files and creates a local `client` binary; all are
experiment artifacts. The output shows runtime metadata and explicitly
distinguishes a fatal TLS alert from a ClientHello. An EOF from `s_client`
after a captured ClientHello is expected because the recording peer closes.

Comparison of selected fields across two independently generated ClientHellos
does not prove an application can inspect and send the same handshake bytes, or
that policy, verification, actual connection behavior, or every offer category
is implemented correctly. In the TLS 1.2-only case, the legacy version field
does not establish the minimum version. The noncontiguous version observation
may reflect local policy or OpenSSL behavior; this probe does not isolate cause.
