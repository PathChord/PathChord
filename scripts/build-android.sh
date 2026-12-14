#!/usr/bin/env bash
# Native debug host. Keep APK contents independent of host Cargo build output.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ANDROID_HOME:?Set ANDROID_HOME to the Android SDK directory}"
export ANDROID_NDK_HOME="${ANDROID_HOME}/ndk/28.2.13676358"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/android}"
export CARGO_PROFILE_DEV_DEBUG=0
if [[ ! -f "$ANDROID_NDK_HOME/source.properties" || "$(cargo ndk --version)" != 'cargo-ndk 4.1.2' ]]; then
    echo 'Install NDK 28.2.13676358 and cargo-ndk 4.1.2' >&2
    exit 1
fi
cargo ndk -t x86_64 -t arm64-v8a --platform 28 -o android/app/src/main/jniLibs \
    build --locked -p pathchord-android
