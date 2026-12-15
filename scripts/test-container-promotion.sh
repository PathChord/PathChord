#!/usr/bin/env bash
# Disposable loopback registry. Requires crane and Docker Buildx.
# The synthetic manifests exercise tag transactions only, never runtime behavior.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
crane registry serve --address 127.0.0.1:0 >"$work/registry.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; rm -rf "$work"' EXIT
for _ in {1..30}; do
    port=$(awk '/serving on port/ {print $NF; exit}' "$work/registry.log")
    if [[ $port =~ ^[0-9]+$ ]]; then break; fi
    sleep .1
done
[[ $port =~ ^[0-9]+$ ]]
export REGISTRY=127.0.0.1:$port/pathchord CANDIDATE=candidate-test CHANNEL=v1.9.0
export GITHUB_OUTPUT="$work/outputs"

for role in egress ingress; do
    repo="$REGISTRY-$role"
    echo "$role" > "$work/role"
    tar -C "$work" -cf "$work/fixture.tar" role
    format=()
    if [[ ${1:-docker} == oci ]]; then format+=(--oci-empty-base); fi
    crane append "${format[@]}" -f "$work/fixture.tar" -t "$repo:fixture"
    for arch in amd64 arm64; do
        crane mutate "$repo:fixture" --set-platform "linux/$arch" -t "$repo:$CANDIDATE-$arch"
    done
done
python3 scripts/container_registry.py stage
export INGRESS EGRESS
INGRESS=$(awk -F= '$1=="ingress" {print $2}' "$GITHUB_OUTPUT")
EGRESS=$(awk -F= '$1=="egress" {print $2}' "$GITHUB_OUTPUT")
[[ -n $INGRESS && -n $EGRESS && $INGRESS != "$EGRESS" ]]
# Simulate losing the runner after tagging just one role.
crane tag "$REGISTRY-egress@$EGRESS" 1.9.0
python3 scripts/container_registry.py promote
python3 scripts/container_registry.py promote
for role in egress ingress; do
    for tag in 1.9.0 1.9 latest; do
        [[ $(crane digest "$REGISTRY-$role:$tag") == "$(crane digest "$REGISTRY-$role:$CANDIDATE")" ]]
    done
done
# A different validated index cannot replace an existing exact version.
export CANDIDATE=candidate-rebuilt
for role in ingress egress; do
    for arch in amd64 arm64; do
        crane mutate "$REGISTRY-$role:candidate-test-$arch" --label build=replaced -t "$REGISTRY-$role:$CANDIDATE-$arch"
    done
done
: > "$GITHUB_OUTPUT"
python3 scripts/container_registry.py stage
INGRESS=$(awk -F= '$1=="ingress" {print $2}' "$GITHUB_OUTPUT")
EGRESS=$(awk -F= '$1=="egress" {print $2}' "$GITHUB_OUTPUT")
if python3 scripts/container_registry.py promote > "$work/conflict" 2>&1; then
    echo 'unexpected exact tag replacement' >&2
    exit 1
fi
grep -q 'immutable tag conflict' "$work/conflict"
for role in ingress egress; do
    [[ $(crane digest "$REGISTRY-$role:1.9.0") == "$(crane digest "$REGISTRY-$role:candidate-test")" ]]
done
echo 'Registry recovery, retry and exact-tag protection passed'
