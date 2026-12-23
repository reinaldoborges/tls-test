# TLS Test

A keyboard-driven Linux tool for inspecting an explicitly requested HTTPS GET
or a bounded set of TLS discovery handshakes. Use it only on endpoints you are
authorized to probe.

```sh
./scripts/test.sh
./scripts/build.sh
./bin/tls-test-linux-amd64
```

Docker is required by the standard Go build and test scripts, but not to run
the binary or build the Ubuntu private-OpenSSL archive. The default screen has
Configuration, Execution, and Report areas. Configure an HTTPS test or
server capability discovery, then focus and activate Start; startup, editing,
navigation, and configuration loading do not make a network request. The
terminal must be at least 80 columns by 25 rows. See the
[usage and safety guide](docs/usage.md) for keyboard controls, local smoke
checks, ARM64, trust, TLS/PQC limitations, privacy, and build details.

**Release is not verified:** native Linux ARM64 execution, the Ubuntu 24.04
private OpenSSL archive, Omarchy, and release workflow gates remain unmet. See
[release evidence](docs/evidence/issue-18-release-validation.md),
[Ubuntu private OpenSSL evidence](docs/evidence/issue-51-private-openssl.md),
[Omarchy OpenSSL evidence](docs/evidence/issue-53-omarchy.md),
and [PQC interoperability evidence](docs/evidence/issue-14-pqc-interoperability.md).
An unreleased [ARM64 image candidate](docs/arm64-image.md) has additional native
validation and backend implementation blockers.
The [release-candidate matrix](docs/evidence/issue-67-release-matrix.md)
records the required native checks and the currently blocked targets.
