#!/usr/bin/env bash
# Runs the module in Envoy against Pebble: a certificate for two names is
# issued over HTTP-01, served, and written as PEM files.
#
# ENVOY_IMAGE chooses the Envoy to test, such as envoyproxy/envoy:v1.40.2.
# It has its own compose project and ports, so it can run beside `make up`. For
# two runs at once, set COMPOSE_PROJECT_NAME and the ports below for one of them.

set -euo pipefail
cd "$(dirname "$0")/.."

export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-envoy-acme-test}
export CHALLTESTSRV_PORT=${CHALLTESTSRV_PORT:-18055}
export PEBBLE_PORT=${PEBBLE_PORT:-18056}
export PEBBLE_MANAGEMENT_PORT=${PEBBLE_MANAGEMENT_PORT:-18057}
export HTTP_PORT=${HTTP_PORT:-18058}
export HTTPS_PORT=${HTTPS_PORT:-18059}
export ADMIN_PORT=${ADMIN_PORT:-18060}

NAMES=(a.example.test b.example.test)
TMP=$(mktemp -d)

finish () {
    local status=$?
    if [[ "$status" -ne 0 ]]; then
        docker compose logs envoy pebble challtestsrv >&2 || true
    fi
    docker compose down -v --remove-orphans --rmi local >/dev/null 2>&1 || true
    rm -rf "$TMP"
    exit "$status"
}
trap finish EXIT

# retry SECONDS COMMAND...: until it succeeds, or for that long.
retry () {
    local until=$((SECONDS + $1))
    shift
    until "$@"; do
        if [[ "$SECONDS" -ge "$until" ]]; then
            echo "FAILED: $*" >&2
            return 1
        fi
        sleep 1
    done
}

dns () {
    curl -sf -X POST "http://127.0.0.1:${CHALLTESTSRV_PORT}/$1" -d "$2" >/dev/null
}

# The certificate served for a name, as PEM.
served () {
    openssl s_client -connect "127.0.0.1:${HTTPS_PORT}" -servername "$1" </dev/null 2>/dev/null | openssl x509 2>/dev/null
}

issued () {
    served "$1" | openssl x509 -noout -issuer 2>/dev/null | grep -q Pebble
}

docker compose down -v --remove-orphans >/dev/null 2>&1 || true
docker compose up --build -d
docker compose exec -T envoy envoy --version

address=$(docker inspect "$(docker compose ps -q envoy)" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
for name in "${NAMES[@]}"; do
    retry 30 dns add-a "{\"host\": \"${name}\", \"addresses\": [\"${address}\"]}"
done

retry 120 issued "${NAMES[0]}"
echo "ok: issued"

# Pebble makes a new root each time it starts.
curl -sSf --cacert config/pebble-certs/pebble.minica.pem "https://localhost:${PEBBLE_MANAGEMENT_PORT}/roots/0" > "${TMP}/root.pem"
for name in "${NAMES[@]}"; do
    curl -sSf --cacert "${TMP}/root.pem" --resolve "${name}:${HTTPS_PORT}:127.0.0.1" "https://${name}:${HTTPS_PORT}/" | grep -q '"hostname": "upstream"'
    for san in "${NAMES[@]}"; do
        served "$name" | openssl x509 -noout -ext subjectAltName | grep -q "DNS:${san}"
    done
    echo "ok: ${name} served, with a certificate for every name"
done

pem=/var/lib/envoy-acme/pem/${NAMES[0]}
in_envoy () {
    docker compose exec -T envoy "$@"
}

in_envoy cat "${pem}/current/fullchain.pem" > "${TMP}/fullchain.pem"
served "${NAMES[0]}" | cmp - <(openssl x509 -in "${TMP}/fullchain.pem")
cmp <(openssl x509 -in "${TMP}/fullchain.pem" -noout -pubkey) <(in_envoy cat "${pem}/current/privkey.pem" | openssl pkey -pubout)
[[ "$(in_envoy stat -L -c '%a %g' "${pem}/current/privkey.pem")" == "640 2000" ]]
echo "ok: the PEM files are those served"

# The certificate is published again at each tick, every 5 seconds here.
link=$(in_envoy stat -c '%i' "${pem}/current")
sleep 12
[[ "$(in_envoy stat -c '%i' "${pem}/current")" == "$link" ]]
echo "ok: the PEM files are only written when they change"
