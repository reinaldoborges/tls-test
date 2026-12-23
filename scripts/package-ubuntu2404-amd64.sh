#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

if [ ! -r /etc/os-release ]; then
	echo "Ubuntu 24.04 AMD64 packaging requires /etc/os-release" >&2
	exit 1
fi
. /etc/os-release
if [ "${ID:-}" != ubuntu ] || [ "${VERSION_ID:-}" != 24.04 ] ||
	[ "$(dpkg --print-architecture 2>/dev/null || true)" != amd64 ] ||
	[ "$(uname -m)" != x86_64 ]; then
	echo "Ubuntu 24.04 AMD64 packaging must run natively on Ubuntu 24.04 amd64" >&2
	exit 1
fi

for tool in cc make perl curl tar sha256sum readelf gzip dpkg ldd ldconfig openssl git; do
	if ! command -v "$tool" >/dev/null 2>&1; then
		echo "required packaging tool not found: $tool" >&2
		exit 1
	fi
done
if ! git diff --quiet HEAD -- || [ -n "$(git ls-files --others --exclude-standard)" ]; then
	echo "packaging requires a clean, committed source tree" >&2
	exit 1
fi

openssl_version=3.5.10
source_url="https://www.openssl.org/source/openssl-$openssl_version.tar.gz"
source_sha256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
source_date_epoch=1796083200
go_version=1.27.5
go_url="https://go.dev/dl/go$go_version.linux-amd64.tar.gz"
go_sha256=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
work=.tmp/ubuntu2404-openssl35-build
package=dist/tls-test-ubuntu-24.04-amd64
archive=dist/tls-test-ubuntu-24.04-amd64.tar.gz
mkdir -p .tmp dist
rm -rf "$work" "$package"
rm -f "$archive" "$archive.sha256"
mkdir -p "$work/source" "$work/stage" "$package/lib" "$package/libexec" "$package/licenses"
trap 'rm -rf "$work"' EXIT HUP INT TERM

curl --fail --location --silent --show-error "$source_url" -o "$work/openssl.tar.gz"
printf '%s  %s\n' "$source_sha256" "$work/openssl.tar.gz" | sha256sum --check -
tar -xzf "$work/openssl.tar.gz" --strip-components=1 -C "$work/source"
curl --fail --location --silent --show-error "$go_url" -o "$work/go.tar.gz"
printf '%s  %s\n' "$go_sha256" "$work/go.tar.gz" | sha256sum --check -
mkdir -p "$work/go"
tar -xzf "$work/go.tar.gz" -C "$work/go"
go_bin="$root/$work/go/go/bin/go"
if [ "$("$go_bin" version)" != "go version go$go_version linux/amd64" ]; then
	echo "pinned Go toolchain version does not match the archive" >&2
	exit 1
fi

(
	cd "$work/source"
	SOURCE_DATE_EPOCH=$source_date_epoch
	CC=cc
	export SOURCE_DATE_EPOCH CC
	unset CFLAGS CPPFLAGS LDFLAGS MAKEFLAGS
	./Configure linux-x86_64 shared no-tests no-apps no-zlib no-zstd \
		--prefix=/usr --openssldir=/usr/lib/ssl --libdir=lib
	make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
	make install_sw DESTDIR="$root/$work/stage"
)

stage="$work/stage/usr"
cp -a "$stage/lib"/libssl.so.3* "$package/lib/"
cp -a "$stage/lib"/libcrypto.so.3* "$package/lib/"
mkdir -p "$package/lib/ossl-modules"
if [ -d "$stage/lib/ossl-modules" ]; then
	cp -a "$stage/lib/ossl-modules/"*.so "$package/lib/ossl-modules/"
fi
if [ ! -f "$package/lib/ossl-modules/legacy.so" ]; then
	echo "OpenSSL build did not produce the required legacy provider module" >&2
	exit 1
fi

unset GOFLAGS GOOS GOARCH GOARM GOEXPERIMENT
GOTOOLCHAIN=local GOSUMDB=sum.golang.org GOOS=linux GOARCH=amd64 \
	GOENV=off CC=cc CGO_ENABLED=1 CGO_CFLAGS="-I$root/$stage/include" \
	CGO_LDFLAGS="-L$root/$stage/lib -Wl,--disable-new-dtags,-rpath,\$ORIGIN/../lib" \
	"$go_bin" build -mod=readonly -trimpath -tags openssl -o "$package/libexec/tls-test" ./cmd/tls-test

cp LICENSE "$package/LICENSE"
cp "$work/source/LICENSE.txt" "$package/licenses/OPENSSL-LICENSE.txt"
cat >"$package/BUILD-INPUTS.txt" <<EOF
Target: Ubuntu 24.04 LTS AMD64 (native build required)
Application source revision: $(git rev-parse HEAD)
Build host: ${PRETTY_NAME:-Ubuntu 24.04}; architecture $(dpkg --print-architecture)
Build host libc: $(dpkg-query -W -f='${Version}' libc6)
OpenSSL: $openssl_version (upstream LTS patch release, released 2026-12-01)
Source URL: $source_url
Source SHA-256: $source_sha256
OpenSSL Configure: linux-x86_64 shared no-tests no-apps no-zlib no-zstd --prefix=/usr --openssldir=/usr/lib/ssl --libdir=lib
Source date epoch: $source_date_epoch
Go toolchain: go$go_version linux/amd64 official archive
Go archive URL: $go_url
Go archive SHA-256: $go_sha256
Go build: CGO_ENABLED=1; GOOS=linux; GOARCH=amd64; tags=openssl; -mod=readonly; -trimpath; GOTOOLCHAIN=local
Build host compiler: $(cc --version | sed -n '1p')
Build host make: $(make --version | sed -n '1p')
Build host Perl: $(perl -e 'print "$^V\n"')
EOF
cat >"$package/README.txt" <<'EOF'
TLS Test for Ubuntu 24.04 AMD64

Run ./tls-test. The application checks that the actual OpenSSL libraries come
from the private directory when OpenSSL is selected. The launcher points to
the bundled provider directory for this process only. Run
./tls-test --openssl-diagnostics for a no-network runtime, trust, provider,
policy and peer-signature-name API check.

The archive bundles its matching OpenSSL shared libraries and legacy provider.
The default provider is built into libcrypto. Ubuntu's /usr/lib/ssl defaults
and their /etc/ssl configuration and trust targets are used. OPENSSL_CONF,
OPENSSL_MODULES, SSL_CERT_FILE and SSL_CERT_DIR non-empty caller overrides are
preserved; the launcher does not change global loader, trust or provider
configuration.
Unavailable or incompatible OpenSSL settings fail locally. TLS backends are
never selected automatically and there is no fallback.

Ubuntu package updates do not update this private OpenSSL copy. Install a
refreshed TLS Test archive when the project publishes one. Verify the archive
checksum and extract the complete bundle. The OpenSSL libraries/providers are
included; a missing libc6 package or ELF loader can prevent startup before
application diagnostics. Do not copy these libraries into system directories
or replace Ubuntu's OpenSSL packages.

Use the tool only with endpoints you are authorized to test. Reports and saved
configuration may contain sensitive data; review the privacy guidance before
exporting or sharing them.
EOF

cat >"$package/tls-test" <<'EOF'
#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
if [ -z "${OPENSSL_MODULES:-}" ]; then
	OPENSSL_MODULES="$root/lib/ossl-modules"
	export OPENSSL_MODULES
fi
TLS_TEST_PRIVATE_OPENSSL_DIR="$root/lib"
export TLS_TEST_PRIVATE_OPENSSL_DIR
exec "$root/libexec/tls-test" "$@"
EOF
chmod 755 "$package/tls-test" "$package/libexec/tls-test"

rm -f "$archive" "$archive.sha256"
tar --sort=name --mtime="@$source_date_epoch" --owner=0 --group=0 --numeric-owner \
	-cf "$work/package.tar" "$package"
gzip -n -9 "$work/package.tar"
mv "$work/package.tar.gz" "$archive"
sha256sum "$archive" >"$archive.sha256"

if ! "$root/scripts/check-ubuntu-private-openssl.sh" "$archive"; then
	rm -f "$archive" "$archive.sha256"
	echo "Ubuntu private OpenSSL package validation failed" >&2
	exit 1
fi
printf 'Created %s\n' "$archive"
