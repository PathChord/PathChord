#!/usr/bin/env python3
"""Verify an official role image against its source archive and exercise checksum rejection."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=["ingress", "egress"])
    parser.add_argument("archive", type=Path)
    parser.add_argument("image")
    args = parser.parse_args()
    role = args.role
    package = args.archive.name.removesuffix(".tar.gz")
    programs = [f"pathchord-{role}d", "pathchordctl"]
    files = [f"/usr/local/bin/{name}" for name in programs]
    with tarfile.open(args.archive) as archive:
        expected = [hashlib.file_digest(archive.extractfile(f"{package}/{name}"), "sha256").hexdigest()
                    for name in programs]
    actual = docker("run", "--rm", "--entrypoint", "sha256sum", args.image, *files)
    if expected != [line.split()[0] for line in actual.splitlines()]:
        raise ValueError("installed payload differs from release archive")

    with tempfile.TemporaryDirectory() as directory:
        invalid = Path(directory, "SHA256SUMS")
        invalid.write_text("0" * 64 + "  " + args.archive.name + "\n")
        result = subprocess.run([Path(__file__).with_name("build-container.sh"), role,
                                 args.archive, invalid, f"pathchord-{role}:invalid"],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if not result.returncode or "package.tar.gz: FAILED" not in result.stdout:
            raise RuntimeError(f"checksum rejection failed:\n{result.stdout}")

        # Inspect all layers, including files deleted from the merged filesystem.
        saved = Path(directory, "image.tar")
        docker("image", "save", "-o", saved, args.image)
        with tarfile.open(saved) as image:
            manifest = json.load(image.extractfile("manifest.json"))[0]
            for blob in manifest["Layers"]:
                with tarfile.open(fileobj=image.extractfile(blob), mode="r|*") as layer:
                    for entry in layer:
                        if not entry.isfile():
                            continue
                        path = Path(entry.name)
                        if ((path.name.startswith("pathchord-") and path.name not in programs)
                                or path.name in {".env", "identity.json", "package.tar.gz"}
                                or path.suffix in {".key", ".secret", ".db", ".sqlite"}
                                or str(path).startswith(("etc/pathchord/", "var/lib/pathchord/"))):
                            raise ValueError(f"unexpected layer file {entry.name}")
    print(f"{role} payload, layers and checksum rejection verified")


if __name__ == "__main__":
    main()
