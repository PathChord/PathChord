"""Publish one self-contained portable directory per platform and architecture."""
import argparse
import filecmp
from pathlib import Path
import re
import shutil
import tarfile
import tempfile
import zipfile

TARGETS = {
    "windows": ["x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"],
    "linux": ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl",
              "armv7-unknown-linux-musleabihf"],
    "macos": ["x86_64-apple-darwin", "aarch64-apple-darwin"],
    "freebsd": ["x86_64-unknown-freebsd"],
}


def assemble(inputs, output, version, platform, target):
    arch = target.split("-")[0]
    windows = platform == "windows"
    ext = ".exe" if windows else ""
    suffix = ".zip" if windows else ".tar.gz"
    name = f"pathchord-{version}-{platform}-{arch}-portable"
    packages = [f"pathchord-{role}-{target}" for role in ("ingress", "egress")]
    if platform == "macos" and not all((inputs / (p + suffix)).is_file() for p in packages):
        print(f"Skipping incomplete best-effort target {target}")
        return
    with tempfile.TemporaryDirectory() as work:
        root = Path(work) / name
        root.mkdir()
        for role, package in zip(("ingress", "egress"), packages):
            archive = inputs / (package + suffix)
            if windows:
                with zipfile.ZipFile(archive) as bundle:
                    bundle.extractall(work)
            else:
                with tarfile.open(archive) as bundle:
                    bundle.extractall(work, filter="data")
            files = [f"pathchord-{role}d{ext}", "pathchordctl" + ext, "LICENSE"]
            if windows and role == "ingress":
                files.extend(["wintun.dll", "Wintun-LICENSE.txt"])
            for filename in files:
                source = Path(work) / package / filename
                dest = root / filename
                if dest.exists():
                    if not filecmp.cmp(source, dest, shallow=False):
                        raise ValueError(f"{target}: inconsistent {filename} between roles")
                    continue
                shutil.copyfile(source, dest)
                dest.chmod(0o644 if filename == "LICENSE" else 0o755)
        if platform in ("windows", "linux") and arch != "armv7":
            gui = root / ("pathchord-desktop" + ext)
            shutil.copyfile(inputs / f"gui-{platform}-{arch}" / gui.name, gui)
            gui.chmod(0o755)
        shutil.make_archive(str(output / name), "zip" if windows else "gztar", work, name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("version")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9][0-9A-Za-z.+_-]*", args.version):
        parser.error("invalid version")
    args.output.mkdir(parents=True, exist_ok=True)
    for os_name, triples in TARGETS.items():
        for triple in triples:
            assemble(args.inputs, args.output, args.version, os_name, triple)
