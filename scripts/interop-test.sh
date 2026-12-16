#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
peer_image='openquantumsafe/oqs-ossl3:interop@sha256:20d2693d0fe51d4c4528cc07a7d8c94aa12c71dd75aa627bbb56de1575b9a3b4'
go_image='golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f'
scratch="$root/.interop-issue14-$$"
hybrid_container="tls-test-issue14-hybrid-$$"
pure_container="tls-test-issue14-pure-$$"
mldsa_container="tls-test-issue14-mldsa-$$"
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
	docker rm -f "$hybrid_container" "$pure_container" "$mldsa_container" >/dev/null 2>&1 || true
	rm -rf "$scratch"
}
trap cleanup EXIT HUP INT TERM

echo "peer_image=$peer_image"
echo "go_image=$go_image"
echo "docker=$(docker version --format '{{.Client.Version}} / {{.Server.Version}}')"
docker run --rm --entrypoint sh "$peer_image" -ec '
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
echo "=== independent OpenSSL ML-DSA-65 TLS certificate / end-to-end client result ==="
docker run --detach --name "$mldsa_container" \
	--volume "$scratch:/interop:ro" --user 0:0 \
	--publish 127.0.0.1::4433 \
	--entrypoint sh "$peer_image" -ec '
	openssl x509 -in /interop/leaf.pem -noout -subject -issuer \
		-provider default -provider oqsprovider
	exec openssl s_server -accept 0.0.0.0:4433 -cert /interop/leaf.pem \
		-key /interop/leaf.key -cert_chain /interop/root.pem -www -tls1_3 \
		-groups X25519MLKEM768 -provider default -provider oqsprovider
' >/dev/null
if [ "$(docker inspect --format '{{.State.Running}}' "$mldsa_container")" != true ]; then
	echo "OpenSSL ML-DSA server failed to start:"
	docker logs "$mldsa_container" 2>&1 || true
	release_blocked=1
else
	if mldsa_port=$(peer_port "$mldsa_container"); then
		run_go_test \
				--env "TLS_TEST_MLDSA_URL=https://localhost:$mldsa_port" \
				--env "TLS_TEST_MLDSA_ROOT=/src/.interop-issue14-$$/root.pem" \
				--env TEST_NAME='^TestOpenSSLMLDSATLSAuthentication$' ||
			release_blocked=1
	else
		echo "OpenSSL ML-DSA server stopped before accepting TLS:"
		docker logs "$mldsa_container" 2>&1 || true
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
