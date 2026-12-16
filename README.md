# TLS Test

A small Linux terminal application for running one explicitly requested HTTPS
GET. It connects directly, verifies certificates and hostnames, reports
available TLS and HTTP details, does not follow redirects, and reads at most
64 KiB of response content by default. It does not check certificate
revocation. Use only with endpoints you are authorized to test.

## Build and test

Docker is required for the pinned Go 1.27.5 toolchain:

```sh
./scripts/test.sh
./scripts/build.sh
```

The build produces host-runnable Linux x86-64 and ARM64 executables under
`bin/`. Run the executable on a supported Linux host without Docker:

```sh
./bin/tls-test-linux-amd64
```

Enter an HTTPS URL and press Enter to run a single GET. The initial screen makes
no network request. Redirects are displayed without following them; HTTP
headers and a bounded response body are shown. The Go TLS API currently does
not expose the negotiated key-exchange group, so the application identifies
that field as unavailable rather than inferring it.

Certificate and hostname verification use system roots by default. Press
Ctrl+T to cycle through system roots, system plus custom CAs, custom CAs only,
and verification disabled. For either custom mode, press Tab and enter a path
to a PEM file containing valid CA certificates, then press Enter. Custom roots
apply only to the test and never modify the system trust store. Missing,
invalid, expired, or non-CA material is reported as an error.

Disabling verification is dangerous: the endpoint's identity is not checked.
The screen warns before the test and marks its outcome unverified. The choice
resets to system trust after starting that test. Peer certificates and verified
chains are reported separately; verification does not check revocation, and
the TLS handshake signature scheme is unavailable through Go's TLS API.
Use Tab to access TLS controls. The default range is TLS 1.2–1.3. Enter
minimum and maximum versions (1.0, 1.1, 1.2 or 1.3); the range includes every
intermediate version. SSL is unsupported. TLS 1.0 and 1.1 are obsolete and
require an explicit `yes` opt-in.

Use Ctrl+L to show the implemented TLS 1.0–1.2 cipher catalog and Ctrl+N to
page through it. Enter comma-separated exact suite names, `default`, or `none`.
Insecure suites (marked `*`) require a separate `yes` opt-in. An explicit empty
selection is rejected unless the range is TLS 1.3 only. Individual TLS 1.3
cipher selection is unsupported; older-suite restrictions do not constrain
TLS 1.3. Unavailable, incompatible, and unsupported options fail rather than
reverting to defaults. Explicit older-suite selections and legacy versions
are rejected under local FIPS mode, where availability cannot be guaranteed.

Use Ctrl+D and Ctrl+U to scroll through the controls and results.
