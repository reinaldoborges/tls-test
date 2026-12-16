#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
peer_image='openquantumsafe/oqs-ossl3:interop@sha256:20d2693d0fe51d4c4528cc07a7d8c94aa12c71dd75aa627bbb56de1575b9a3b4'
auth_peer_image='openquantumsafe/oqs-ossl3@sha256:b003be4d81f141c26c2e6e2ad93072435ce58e760b38754b1aa008f98c92645d'
go_image='golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f'
scratch="$root/.interop-issue14-$$"
hybrid_container="tls-test-issue14-hybrid-$$"
pure_container="tls-test-issue14-pure-$$"
auth_container="tls-test-issue14-mldsa-auth-$$"
checks_failed=0
release_blocked=0

if [ "$(uname -s)" != Linux ]; then
	echo "The controlled peer runner currently requires Linux Docker host networking." >&2
	exit 1
fi
if [ -e "$scratch" ]; then
	echo "Refusing to overwrite existing scratch path: $scratch" >&2
	exit 1
fi
mkdir -p "$scratch"

cleanup() {
	docker rm -f "$hybrid_container" "$pure_container" "$auth_container" >/dev/null 2>&1 || true
	rm -rf "$scratch"
}
trap cleanup EXIT HUP INT TERM

wait_for_file() {
	container=$1
	path=$2
	attempt=0
	while [ "$attempt" -lt 60 ]; do
		if docker exec "$container" test -s "$path" >/dev/null 2>&1; then
			return 0
		fi
		if [ "$(docker inspect --format '{{.State.Running}}' "$container" 2>/dev/null || true)" != true ]; then
			return 1
		fi
		attempt=$((attempt + 1))
		sleep 1
	done
	return 1
}

echo "peer_image=$peer_image"
echo "auth_peer_image=$auth_peer_image"
echo "go_image=$go_image"
echo "docker=$(docker version --format '{{.Client.Version}} / {{.Server.Version}}')"
docker run --rm --entrypoint sh "$peer_image" -ec '
	openssl version
	openssl list -providers -verbose
'
docker run --rm --env OPENSSL_CONF=/dev/null --entrypoint sh "$auth_peer_image" -ec '
	openssl version
	openssl list -providers -verbose
'

start_ecdsa_peer() {
	name=$1
	group=$2
	cert=$3
	docker run --detach --name "$name" \
		--publish 127.0.0.1::4433 \
		--env "TLS_GROUP=$group" \
		--entrypoint sh "$peer_image" -ec '
		openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
			-keyout /home/oqs/server.key -out /home/oqs/server.pem -days 2 \
			-subj /CN=localhost -addext subjectAltName=DNS:localhost
		exec openssl s_server -accept 0.0.0.0:4433 -cert /home/oqs/server.pem \
			-key /home/oqs/server.key -www -tls1_3 -groups "$TLS_GROUP" \
			-provider default -provider oqsprovider
	' >/dev/null
	wait_for_file "$name" /home/oqs/server.pem
	docker cp "$name:/home/oqs/server.pem" "$cert" >/dev/null
}

peer_port() {
	mapping=$(docker port "$1" 4433/tcp) || return 1
	printf '%s\n' "$mapping" | sed 's/.*://'
}

run_go_test() {
	docker run --rm --network host \
		--volume "$root:/src" --workdir /src \
		--env GOTOOLCHAIN=local --env GOSUMDB=sum.golang.org \
		"$@" "$go_image" sh -ec '
		test "$(go env GOVERSION)" = go1.27.5
		exec go test -mod=readonly -v ./internal/httpscheck -run "$TEST_NAME" -count=1
	' sh
}

run_ecdsa_group() {
	label=$1
	container=$2
	openssl_group=$3
	go_group=$4
	cert="$scratch/$label.pem"
	echo
	echo "=== independent ECDSA peer / requested TLS group: $go_group ==="
	start_ecdsa_peer "$container" "$openssl_group" "$cert"
	port=$(peer_port "$container")
	run_go_test \
		--env "TLS_TEST_INTEROP_URL=https://localhost:$port" \
		--env "TLS_TEST_INTEROP_CA=/src/.interop-issue14-$$/$label.pem" \
		--env "TLS_TEST_INTEROP_GROUP=$go_group" \
		--env TEST_NAME='^TestOpenSSLPeerNegotiatesRequestedGroup$' ||
		checks_failed=1
	docker rm -f "$container" >/dev/null 2>&1 || true
}

run_ecdsa_group hybrid "$hybrid_container" X25519MLKEM768 X25519MLKEM768
run_ecdsa_group pure "$pure_container" mlkem1024 MLKEM1024

echo
echo "=== pure ML-DSA-65 chain / Go X.509 validation ==="
run_go_test \
		--env "TLS_TEST_MLDSA_EXPORT_DIR=/src/.interop-issue14-$$" \
		--env TEST_NAME='^TestMLDSAX509ChainValidatesSeparately$' ||
	checks_failed=1

echo
echo "=== OpenSSL OQS provider validation of Go-generated ML-DSA-65 chain ==="
if docker run --rm --volume "$scratch:/interop:ro" --workdir /interop \
	--entrypoint sh "$peer_image" -ec \
	'openssl verify -provider default -provider oqsprovider -CAfile root.pem leaf.pem'; then
	echo "OpenSSL ML-DSA chain validation succeeded."
else
	echo "OpenSSL ML-DSA chain validation failed."
	checks_failed=1
fi

echo
echo "=== current OpenSSL native ML-DSA-65 TLS server / Go client authentication ==="
docker run --detach --name "$auth_container" \
	--env OPENSSL_CONF=/dev/null \
	--publish 127.0.0.1::4433 \
	--entrypoint sh "$auth_peer_image" -ec '
	openssl genpkey -algorithm ML-DSA-65 -out /home/oqs/root.key
	openssl req -new -x509 -key /home/oqs/root.key -out /home/oqs/root.pem -days 2 \
		-subj "/CN=tls-test issue 14 ML-DSA root" \
		-addext "basicConstraints=critical,CA:TRUE" \
		-addext "keyUsage=critical,keyCertSign,cRLSign"
	openssl genpkey -algorithm ML-DSA-65 -out /home/oqs/leaf.key
	openssl req -new -key /home/oqs/leaf.key -out /home/oqs/leaf.csr -subj /CN=localhost
	printf "%s\n" \
		"basicConstraints=critical,CA:FALSE" \
		"keyUsage=critical,digitalSignature" \
		"extendedKeyUsage=serverAuth" \
		"subjectAltName=DNS:localhost" > /home/oqs/leaf.ext
	openssl x509 -req -in /home/oqs/leaf.csr -CA /home/oqs/root.pem \
		-CAkey /home/oqs/root.key -CAcreateserial -out /home/oqs/leaf.pem \
		-days 2 -extfile /home/oqs/leaf.ext
	openssl verify -CAfile /home/oqs/root.pem /home/oqs/leaf.pem
	openssl x509 -in /home/oqs/leaf.pem -noout -subject -issuer -text |
		grep -E "Signature Algorithm|Public Key Algorithm|DNS:" | head -8
	exec openssl s_server -accept 0.0.0.0:4433 -cert /home/oqs/leaf.pem \
		-key /home/oqs/leaf.key -cert_chain /home/oqs/root.pem -www -tls1_3 \
		-groups X25519 -sigalgs mldsa65 -trace -provider default
' >/dev/null
if ! wait_for_file "$auth_container" /home/oqs/root.pem ||
	! wait_for_file "$auth_container" /home/oqs/leaf.pem; then
	echo "Current OpenSSL ML-DSA server failed to start:"
	docker logs "$auth_container" 2>&1 || true
	release_blocked=1
else
	docker cp "$auth_container:/home/oqs/root.pem" "$scratch/native-root.pem" >/dev/null
	if [ "$(docker inspect --format '{{.State.Running}}' "$auth_container")" != true ]; then
		echo "Current OpenSSL ML-DSA server failed after generating its chain:"
		docker logs "$auth_container" 2>&1 || true
		release_blocked=1
	elif mldsa_port=$(peer_port "$auth_container"); then
		if run_go_test \
				--env "TLS_TEST_MLDSA_URL=https://localhost:$mldsa_port" \
				--env "TLS_TEST_MLDSA_ROOT=/src/.interop-issue14-$$/native-root.pem" \
				--env TEST_NAME='^TestOpenSSLMLDSATLSAuthentication$'; then
			:
		else
			release_blocked=1
			echo "OpenSSL server log after the Go ML-DSA handshake:"
			docker logs "$auth_container" 2>&1 || true
		fi
	else
		echo "Current OpenSSL ML-DSA server stopped before accepting TLS:"
		docker logs "$auth_container" 2>&1 || true
		release_blocked=1
	fi
fi

echo
if [ "$checks_failed" -ne 0 ]; then
	echo "INTEROP CHECK FAILED: one or more controlled checks did not match their expected result."
	exit 1
fi
echo "KEX groups and standalone ML-DSA X.509 validation were exercised."
if [ "$release_blocked" -ne 0 ]; then
	echo "RELEASE GATE BLOCKED: end-to-end TLS authentication using the ML-DSA certificate did not succeed."
	exit 2
fi
echo "RELEASE GATE PASSED: independent PQC exchange and ML-DSA TLS authentication succeeded."
