"""Inspect the debug host ABI and asset allowlists before installing it."""

from pathlib import Path
from zipfile import ZipFile

root = Path(__file__).resolve().parent
abis = {"arm64-v8a": 183, "x86_64": 62}
libraries = {f"lib/{abi}/libpathchord_android.so": machine for abi, machine in abis.items()}
graphics = {f"lib/{abi}/libandroidx.graphics.path.so": machine for abi, machine in abis.items()}
profile = "assets/ingress-tun.yaml"

with ZipFile(root / "app/build/outputs/apk/debug/app-debug.apk") as apk:
    packaged = [path for path in apk.namelist() if path.startswith(("lib/", "assets/"))]
    if sorted(packaged) != sorted([*libraries, *graphics, profile]):
        raise SystemExit(f"Unexpected native libraries or assets: {packaged}")
    if apk.read(profile) != (root.parent / "examples/ingress-tun.yaml").read_bytes():
        raise SystemExit("Debug profile differs from the public TUN example")
    for path, machine in {**libraries, **graphics}.items():
        data = apk.read(path)
        if data[:6] != b"\x7fELF\x02\x01" or int.from_bytes(data[18:20], "little") != machine:
            raise SystemExit(f"Expected 64-bit Android ELF in {path}")
        if path in graphics:
            continue
        for method in ("version", "pairingDocument", "pairingProfile", "acceptsCard", "validateProfile", "editProfile", "routeInventory", "validateRoutes", "requiresIdentity", "generateIdentity", "fingerprint", "manage", "networkChanged", "networkUsage", "start", "stop", "running"):
            if f"Java_org_pathchord_android_NativeBridge_{method}".encode() not in data:
                raise SystemExit(f"Missing JNI export {method} in {path}")
        # Shared control code contains pathchord_egress_* metric names.
        # CI also checks the actual Cargo dependency graph for each target.
        if b"pathchord_egress::" in data or b"crates/pathchord-egress/" in data:
            raise SystemExit(f"Egress runtime found in {path}")
    for path in apk.namelist():
        if path.endswith((".pem", ".key", ".jks", ".keystore", ".secret", ".env")):
            raise SystemExit(f"Private fixture in APK: {path}")
print("Checked both native libraries and the public TUN example")
