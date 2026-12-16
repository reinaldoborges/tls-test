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
