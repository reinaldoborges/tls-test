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
