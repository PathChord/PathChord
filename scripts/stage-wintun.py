"""Stage the unchanged target DLL and redistributable license from locked tun-rs."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import tomllib

TARGETS = {
    "x86_64-pc-windows-msvc": ("amd64.dll", "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"),
    "aarch64-pc-windows-msvc": ("arm64.dll", "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80"),
}


def stage(target, output):
    lock = Path(__file__).resolve().parents[1] / "Cargo.lock"
    version, = [p["version"] for p in tomllib.loads(lock.read_text(encoding="utf-8"))["package"]
                if p["name"] == "tun-rs"]
    home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
    filename, digest = TARGETS[target]
    candidates = (home / "registry/src").glob(f"*/tun-rs-{version}/vendor/wintun-0.14.1")
    source = next((path for path in candidates if (path / filename).is_file() and
                   hashlib.sha256((path / filename).read_bytes()).hexdigest() == digest), None)
    if source is None:
        raise ValueError(f"Missing verified Wintun for {target}. Build the locked Ingress target first.")
    output.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source / filename, output / "wintun.dll")
    shutil.copyfile(source / "LICENSE.txt", output / "Wintun-LICENSE.txt")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("output", type=Path)
    options = parser.parse_args()
    stage(options.target, options.output)
