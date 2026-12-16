# TLS Test

A keyboard-driven Linux tool for inspecting an explicitly requested HTTPS GET
or a bounded set of TLS discovery handshakes. Use it only on endpoints you are
authorized to probe.

```sh
./scripts/test.sh
./scripts/build.sh
./bin/tls-test-linux-amd64
```

Docker is required to build and test, not to run the binary. Enter an HTTPS URL
and press Enter for one GET; Ctrl+S starts discovery separately. No network
request is made on startup. See the [usage and safety guide](docs/usage.md) for
controls, ARM64, trust, TLS/PQC limitations, privacy and build details.

**Release is not verified:** native Linux ARM64 execution and workflow gates
remain unmet. See [release evidence](docs/evidence/issue-18-release-validation.md)
and [PQC interoperability evidence](docs/evidence/issue-14-pqc-interoperability.md).
