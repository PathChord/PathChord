#!/usr/bin/env bash
# Use a disposable emulator. The two cases deliberately change the debug app's VPN consent.
set -euo pipefail
cd "$(dirname "$0")"
serial=${1:?Pass the emulator serial}
if [[ "$serial" != emulator-* || "$(adb -s "$serial" shell getprop ro.kernel.qemu | tr -d '\r')" != 1 ]]; then
    echo 'Refusing to run on a physical device' >&2
    exit 1
fi

package=org.pathchord.android.debug
adb -s "$serial" install -r -t app/build/outputs/apk/debug/app-debug.apk
adb -s "$serial" install -r -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
# Keep the Android 13+ notification prompt from taking focus during VPN keyboard tests.
if (( $(adb -s "$serial" shell getprop ro.build.version.sdk | tr -d '\r') >= 33 )); then
    adb -s "$serial" shell pm grant "$package" android.permission.POST_NOTIFICATIONS
fi
run_case() {
    adb -s "$serial" shell appops set "$package" ACTIVATE_VPN "$1"
    local output
    output=$(adb -s "$serial" shell am instrument -w -e class \
        "org.pathchord.android.$2" \
        "$package.test/androidx.test.runner.AndroidJUnitRunner")
    printf '%s\n' "$output"
    grep -Eq 'OK \([1-9][0-9]* tests?\)' <<<"$output"
}
trap 'adb -s "$serial" shell appops set "$package" ACTIVATE_VPN default' EXIT
run_case deny 'VpnSmokeTest#denied'
run_case allow 'VpnSmokeTest#lifecycle'
run_case allow ProfileStoreTest
run_case allow ClientUiTest
run_case allow DeploymentTest
run_case allow NetworkHostTest
