#!/usr/bin/env bash
# Usage: build-container.sh ROLE ARCHIVE SHA256SUMS [TAG]
set -euo pipefail
if [[ $# -lt 3 || $# -gt 4 || ! $1 =~ ^(egress|ingress)$ ]]; then
    echo "usage: $0 {egress|ingress} ARCHIVE SHA256SUMS [TAG]" >&2
    exit 2
fi
role=$1
name=$(basename "$2")
case "$name" in
    pathchord-"$role"-x86_64-unknown-linux-musl.tar.gz) arch=amd64 ;;
    pathchord-"$role"-aarch64-unknown-linux-musl.tar.gz) arch=arm64 ;;
    *) echo "unexpected role or target in $name" >&2; exit 2 ;;
esac
digest=$(awk -v name="$name" '$2 == name { print $1 }' "$3")
[[ $digest =~ ^[[:xdigit:]]{64}$ ]] || { echo "missing or ambiguous checksum for $name" >&2; exit 1; }
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT
cp "$2" "$context/package.tar.gz"
printf '%s  package.tar.gz\n' "$digest" > "$context/SHA256SUMS"
labels=()
if [[ -n ${PATHCHORD_IMAGE_REVISION:-} ]]; then
    labels+=(--label "org.opencontainers.image.source=https://github.com/PathChord/PathChord"
             --label "org.opencontainers.image.revision=$PATHCHORD_IMAGE_REVISION"
             --label "org.opencontainers.image.version=${PATHCHORD_IMAGE_VERSION:?}")
fi
docker build "${labels[@]}" --platform "linux/$arch" --build-arg "ROLE=$role" --target "$role" \
    --tag "${4:-pathchord-$role:local}" --file "$(dirname "$0")/../packaging/docker/Dockerfile" "$context"
