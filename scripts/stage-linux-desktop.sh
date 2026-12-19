#!/usr/bin/env bash
set -euo pipefail

bundle=${1:?expected Tauri bundle directory}
dest=${2:?expected output directory}
prefix="pathchord-desktop-${PATHCHORD_VERSION:?}-linux-x86_64"
mkdir -p "$dest"
for format in deb rpm; do
    files=("$bundle/$format/"*."$format")
    [[ ${#files[@]} == 1 && -f ${files[0]} ]] || {
        echo "Expected one $format package" >&2
        exit 1
    }
    if [[ $format == deb ]]; then
        listing=$(bsdtar -xOf "${files[0]}" 'data.tar.*' | bsdtar -tf -)
    else
        listing=$(bsdtar -tf "${files[0]}")
    fi
    for entry in usr/bin/pathchord-desktop{,-ingressd,-ctl} usr/share/applications/PathChord.desktop; do
        grep -Fxq -e "$entry" -e "./$entry" <<< "$listing" || {
            echo "Missing $entry in $format package" >&2
            exit 1
        }
    done
    cp "${files[0]}" "$dest/$prefix.$format"
done
