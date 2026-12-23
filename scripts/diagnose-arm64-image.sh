#!/bin/sh
set -eu

if [ "$(uname -s)" != Linux ] || { [ "$(uname -m)" != aarch64 ] && [ "$(uname -m)" != arm64 ]; }; then
	echo "Diagnostics require a native Linux ARM64 host; emulation is not supported." >&2
	exit 1
fi
daemon=$(docker info --format '{{.OSType}}/{{.Architecture}}')
case "$daemon" in
	linux/aarch64|linux/arm64) ;;
	*) echo "Diagnostics require a native Linux ARM64 Docker daemon (got $daemon)." >&2; exit 1 ;;
esac
image=${IMAGE:-tls-test:arm64}
platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")
[ "$platform" = linux/arm64 ] || { echo "Expected linux/arm64 image, got $platform." >&2; exit 1; }
docker image inspect --format 'image={{.Id}} revision={{index .Config.Labels "org.opencontainers.image.revision"}} platform={{.Os}}/{{.Architecture}}' "$image"
exec docker run --rm --entrypoint /bin/sh "$image" -ec '
	echo "runtime=$(uname -sm)"
	[ "$(uname -m)" = aarch64 ]
	test -s /etc/ssl/certs/ca-certificates.crt
	cat /usr/share/doc/tls-test/build-provenance.txt
	cat /usr/share/doc/tls-test/ca-certificates-version.txt
	sha256sum /usr/local/bin/tls-test /opt/tls-test/openssl/lib/libssl.so.3 \
		/opt/tls-test/openssl/lib/libcrypto.so.3 /etc/ssl/certs/ca-certificates.crt
	libs=$(ldd /usr/local/bin/tls-test)
	printf "%s\n" "$libs"
	case "$libs" in *"not found"*) exit 1;; esac
	case "$libs" in *"/opt/tls-test/openssl/lib/libssl.so.3"*) ;; *) exit 1;; esac
	case "$libs" in *"/opt/tls-test/openssl/lib/libcrypto.so.3"*) ;; *) exit 1;; esac
	version=$(/lib/ld-linux-aarch64.so.1 --library-path /opt/tls-test/openssl/lib /opt/tls-test/openssl/bin/openssl version)
	case "$version" in "OpenSSL 3.5.7 "*) ;; *) echo "Unexpected OpenSSL version: $version" >&2; exit 1;; esac
	/lib/ld-linux-aarch64.so.1 --library-path /opt/tls-test/openssl/lib /opt/tls-test/openssl/bin/openssl version -a
	providers=$(/lib/ld-linux-aarch64.so.1 --library-path /opt/tls-test/openssl/lib /opt/tls-test/openssl/bin/openssl list -providers -verbose)
	printf "%s\n" "$providers"
	printf "%s\n" "$providers" | awk \
		"/^  [^ ]/ { found=0 } /^  default$/ { found=1; next } found && /^    status: active$/ { active=1 } END { exit !active }"
'
