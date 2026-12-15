#!/usr/bin/env bash
# Exercise only a fresh, project-scoped volume. Never reuse an operator's state.
set -euo pipefail
cd "$(dirname "$0")/.."
compose=(docker compose -p "pc-egress-check-$$-$RANDOM" -f packaging/docker/compose.egress.yaml)
export PATHCHORD_EGRESS_PORT=0 PATHCHORD_EGRESS_BIND=127.0.0.1
trap '"${compose[@]}" down -v --timeout 5' EXIT
key=/var/lib/pathchord/egress/identity.json
run_once() {
    "${compose[@]}" run --rm -T --entrypoint "$1" egress "${@:2}"
}
reject_start() {
    local output
    if output=$(timeout 15 "${compose[@]}" run --rm -T egress 2>&1); then
        echo 'daemon accepted invalid identity' >&2
        exit 1
    else
        [[ $? != 124 ]]
    fi
    if ! grep -Eqi 'invalid_identity|insecure_identity_permissions|private_file_io_failed' <<<"$output" ||
        grep -Eq 'DO_NOT_LOG|PRIVATE KEY|PATHCHORD-IDENTITY-V2' <<<"$output"; then
        echo 'expected a safe identity diagnostic' >&2
        exit 1
    fi
}
"${compose[@]}" config -q
reject_start
run_once sh -ec 'test ! -e "$1"; echo DO_NOT_LOG > "$1"; chmod 600 "$1"' sh "$key"
reject_start
run_once sh -ec 'test "$(cat "$1")" = DO_NOT_LOG; rm "$1"' sh "$key"
run_once pathchordctl keygen --identity-file "$key"
before=$(run_once sha256sum "$key")
run_once chmod 644 "$key"
reject_start
run_once chmod 000 "$key"
reject_start
run_once chmod 600 "$key"
[[ $(run_once sha256sum "$key") == "$before" ]]
"${compose[@]}" up -d --wait --wait-timeout 45
id=$("${compose[@]}" ps -q egress)
[[ $(docker inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.Privileged}} {{len .HostConfig.Devices}}' "$id") == 'true false 0' ]]
docker exec "$id" sh -ec '
    test "$(id -u):$(id -g)" = 10001:10001
    grep -Eq "^CapEff:[[:space:]]+0+$" /proc/1/status
    grep -Eq "^CapPrm:[[:space:]]+0+$" /proc/1/status
    test ! -e /dev/net/tun
    test -S /run/pathchord/egress.sock
    test "$(stat -c %a /run/pathchord/egress.sock)" = 660
    test "$(stat -c %a /var/lib/pathchord/egress)" = 700
    grep -q " /etc/pathchord/egress ro," /proc/self/mountinfo
    grep -q " /run/pathchord .* - tmpfs " /proc/self/mountinfo
    pathchordctl --role egress is-ready
    pathchordctl --role egress status
'
