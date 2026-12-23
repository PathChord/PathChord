"""Preflight a rolling update before uploading or removing release files."""
import json
from pathlib import Path
import re
import sys

from package_version import NIGHTLY


def obsolete(release, version, files):
    current = NIGHTLY.fullmatch(version)
    if not current:
        raise ValueError("invalid nightly version")
    previous = re.search(r"/actions/runs/([0-9]+)", release["body"] or "")
    if previous and int(previous[1]) > int(current[3]):
        raise ValueError("refusing to replace a newer nightly run")
    if not release["isPrerelease"]:
        raise ValueError("nightly must be a prerelease")
    for asset in release["assets"]:
        name = asset["name"]
        if name.startswith("pathchord-") and name not in files and name.endswith(
            (".zip", ".tar.gz", "-setup.exe", ".rpm", ".deb", ".apk", ".pkg", ".pkg.tar.zst")
        ):
            yield name


if __name__ == "__main__":
    for name in obsolete(json.load(sys.stdin), sys.argv[1], {p.name for p in Path("dist").iterdir()}):
        print(name)
