#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
	echo "usage: $0 dist/tls-test-ubuntu-24.04-amd64.tar.gz" >&2
	exit 2
fi

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
archive=$1
case "$archive" in
	/*) ;;
	*) archive="$root/$archive" ;;
esac
if [ ! -f "$archive" ]; then
	echo "archive not found: $archive" >&2
	exit 1
fi

work="$root/.tmp/ubuntu2404-private-openssl-check"
rm -rf "$work"
mkdir -p "$work"
trap 'rm -rf "$work"' EXIT HUP INT TERM

sha256sum --check "$archive.sha256"
tar -tzf "$archive" | grep -q '^dist/tls-test-ubuntu-24.04-amd64/tls-test$'
tar -xzf "$archive" -C "$work"
bundle="$work/dist/tls-test-ubuntu-24.04-amd64"
binary="$bundle/libexec/tls-test"

if ! readelf -d "$binary" | grep -F '(RPATH)' | grep -Fq '$ORIGIN/../lib'; then
	echo "executable is missing its application-local DT_RPATH" >&2
	exit 1
fi
if readelf -d "$binary" | grep -Fq '(RUNPATH)'; then
	echo "executable uses DT_RUNPATH rather than recursive application-local DT_RPATH" >&2
	exit 1
fi
if [ ! -s "$bundle/lib/libssl.so.3" ] || [ ! -s "$bundle/lib/libcrypto.so.3" ] ||
	[ ! -s "$bundle/lib/ossl-modules/legacy.so" ]; then
	echo "private OpenSSL libraries or required provider module are missing" >&2
	exit 1
fi
grep -Fq 'OpenSSL: 3.5.10 ' "$bundle/BUILD-INPUTS.txt"
grep -Eq '^Application source revision: [0-9a-f]{40}$' "$bundle/BUILD-INPUTS.txt"
grep -Fq 'Source SHA-256: 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03' \
	"$bundle/BUILD-INPUTS.txt"
test -s "$bundle/licenses/OPENSSL-LICENSE.txt"
test -s "$bundle/README.txt"
system_ca_file=/usr/lib/ssl/cert.pem
if [ ! -r "$system_ca_file" ] || [ ! -d /usr/lib/ssl/certs ] ||
	[ ! -r /usr/lib/ssl/openssl.cnf ]; then
	echo "Ubuntu standard OpenSSL config or trust paths are unavailable" >&2
	exit 1
fi

loader_report=$(ldd -r "$binary")
ssl_loaded=$(printf '%s\n' "$loader_report" | awk '/libssl\.so\.3 =>/ { print $3; exit }')
crypto_loaded=$(printf '%s\n' "$loader_report" | awk '/libcrypto\.so\.3 =>/ { print $3; exit }')
if [ -z "$ssl_loaded" ] || [ -z "$crypto_loaded" ] ||
	[ "$(readlink -f "$ssl_loaded")" != "$(readlink -f "$bundle/lib/libssl.so.3")" ] ||
	[ "$(readlink -f "$crypto_loaded")" != "$(readlink -f "$bundle/lib/libcrypto.so.3")" ]; then
	echo "a system OpenSSL library was selected for the packaged executable" >&2
	printf '%s\n' "$loader_report" >&2
	exit 1
fi
provider_report=$(env LD_LIBRARY_PATH="$bundle/lib" ldd -r "$bundle/lib/ossl-modules/legacy.so")
provider_crypto=$(printf '%s\n' "$provider_report" | awk '/libcrypto\.so\.3 =>/ { print $3; exit }')
if [ -z "$provider_crypto" ] ||
	[ "$(readlink -f "$provider_crypto")" != "$(readlink -f "$bundle/lib/libcrypto.so.3")" ] ||
	printf '%s\n' "$provider_report" | grep -Fq 'undefined symbol'; then
	echo "bundled provider dependencies do not resolve against the private libcrypto" >&2
	printf '%s\n' "$provider_report" >&2
	exit 1
fi

diagnostics=$(env -u OPENSSL_CONF -u OPENSSL_MODULES -u SSL_CERT_FILE -u SSL_CERT_DIR \
	"$bundle/tls-test" --openssl-diagnostics)
printf '%s\n' "$diagnostics" | grep -Fq 'OpenSSL 3.5.10'
printf '%s\n' "$diagnostics" | grep -Fq 'default provider available'
printf '%s\n' "$diagnostics" | grep -Fq 'legacy provider load self-test passed'
printf '%s\n' "$diagnostics" | grep -Eq 'trusted certificates loaded: [1-9][0-9]*'
printf '%s\n' "$diagnostics" | grep -Fq 'peer-signature-name self-test passed'
reported_ssl=$(printf '%s\n' "$diagnostics" | sed -n 's/.*libssl: \([^ ]*\) (build ID.*/\1/p')
reported_crypto=$(printf '%s\n' "$diagnostics" | sed -n 's/.*libcrypto: \([^ ]*\) (build ID.*/\1/p')
if [ -z "$reported_ssl" ] || [ -z "$reported_crypto" ] ||
	[ "$(readlink -f "$reported_ssl")" != "$(readlink -f "$bundle/lib/libssl.so.3")" ] ||
	[ "$(readlink -f "$reported_crypto")" != "$(readlink -f "$bundle/lib/libcrypto.so.3")" ]; then
	echo "runtime diagnostics did not identify the private OpenSSL pair" >&2
	printf '%s\n' "$diagnostics" >&2
	exit 1
fi

mkdir -p "$work/empty-ca-dir"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
	-addext 'basicConstraints=critical,CA:TRUE' \
	-addext 'keyUsage=critical,keyCertSign,cRLSign' \
	-subj '/CN=tls-test private trust check' \
	-keyout "$work/trust-key.pem" -out "$work/custom-ca.pem" >/dev/null 2>&1
custom_trust=$(env -u OPENSSL_CONF -u OPENSSL_MODULES \
	SSL_CERT_FILE="$work/custom-ca.pem" SSL_CERT_DIR="$work/empty-ca-dir" \
	"$bundle/tls-test" --openssl-diagnostics)
printf '%s\n' "$custom_trust" | grep -Fq 'trusted certificates loaded: 1'

cat >"$work/restrictive.cnf" <<'EOF'
config_diagnostics = 1
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect
ssl_conf = ssl_sect

[provider_sect]
default = default_sect
legacy = legacy_sect

[default_sect]
activate = 1

[legacy_sect]
activate = 1

[ssl_sect]
system_default = tls_system_default

[tls_system_default]
MinProtocol = TLSv1.3
EOF
restricted=$(env -u OPENSSL_MODULES -u SSL_CERT_FILE -u SSL_CERT_DIR \
	SSL_CERT_FILE="$system_ca_file" SSL_CERT_DIR=/etc/ssl/certs \
	OPENSSL_CONF="$work/restrictive.cnf" "$bundle/tls-test" --openssl-diagnostics)
printf '%s\n' "$restricted" | grep -Fq 'min=TLS 1.3'

mkdir -p "$work/empty-provider-dir"
if env -u SSL_CERT_FILE -u SSL_CERT_DIR \
	SSL_CERT_FILE="$system_ca_file" SSL_CERT_DIR=/etc/ssl/certs \
	OPENSSL_MODULES="$work/empty-provider-dir" OPENSSL_CONF="$work/restrictive.cnf" \
	"$bundle/tls-test" --openssl-diagnostics >"$work/explicit-modules.out" 2>&1; then
	echo "launcher replaced an explicit provider-module path" >&2
	exit 1
fi
grep -Fq 'no fallback to Go' "$work/explicit-modules.out"

cat >"$work/missing-provider.cnf" <<EOF
config_diagnostics = 1
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
missing = missing_sect
[missing_sect]
activate = 1
module = $work/provider-that-does-not-exist.so
EOF
if env -u OPENSSL_MODULES OPENSSL_CONF="$work/missing-provider.cnf" \
	"$bundle/tls-test" --openssl-diagnostics >"$work/missing-provider.out" 2>&1; then
	echo "OpenSSL unexpectedly accepted an unavailable configured provider" >&2
	exit 1
fi
grep -Fq 'no fallback to Go' "$work/missing-provider.out"

system_ssl=$(ldconfig -p | awk '$1 == "libssl.so.3" { print $NF; exit }')
system_crypto=$(ldconfig -p | awk '$1 == "libcrypto.so.3" { print $NF; exit }')
if [ -z "$system_ssl" ] || [ -z "$system_crypto" ]; then
	echo "system OpenSSL 3 libraries are required for the coexistence check" >&2
	exit 1
fi
system_version_before=$(openssl version)
if LD_PRELOAD="$system_ssl:$system_crypto" "$bundle/tls-test" --openssl-diagnostics \
	>"$work/interposed.out" 2>&1; then
	echo "packaged runtime accepted system OpenSSL interposition" >&2
	exit 1
fi
if grep -Fq 'no fallback to Go' "$work/interposed.out"; then
	if ! grep -Eq 'header/runtime version mismatch|application-private directory' "$work/interposed.out"; then
		echo "system OpenSSL interposition was not identified by runtime diagnostics" >&2
		cat "$work/interposed.out" >&2
		exit 1
	fi
elif ! grep -Eq 'undefined symbol|version .* not found' "$work/interposed.out"; then
	echo "system OpenSSL interposition was not safely refused by the loader" >&2
	cat "$work/interposed.out" >&2
	exit 1
fi
system_version_after=$(openssl version)
if [ "$system_version_before" != "$system_version_after" ]; then
	echo "packaging checks changed system OpenSSL" >&2
	exit 1
fi

printf 'Private OpenSSL package checks passed: %s\n' "$archive"
