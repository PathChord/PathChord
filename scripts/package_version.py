"""Resolve release identity once, before the build matrix fans out."""
import os
import re
import subprocess
import tomllib
from datetime import datetime, timezone
from pathlib import Path

NUMBER = r"(?:0|[1-9][0-9]*)"
STABLE = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}")
NIGHTLY = re.compile(rf"({STABLE.pattern})-nightly\.([0-9]{{8}})\.({NUMBER})")


def resolve(base, tag, override, tags, created, run, commit):
    if not STABLE.fullmatch(base) or (override and override != base):
        raise ValueError("expected the workspace stable version without an override")
    if not re.fullmatch("[a-f0-9]{40}", commit):
        raise ValueError("invalid revision")
    if tag:
        if tag.removeprefix("v") != base:
            raise ValueError("release tag disagrees with workspace version")
        version = base
        versions = dict.fromkeys(("deb_rpm", "arch", "alpine", "freebsd"), base)
    else:
        current = tuple(map(int, base.split(".")))
        for name in tags:
            prior = name.removeprefix("v")
            if STABLE.fullmatch(prior) and tuple(map(int, prior.split("."))) >= current:
                raise ValueError(f"advance workspace version beyond {name} before building nightly")
        if not re.fullmatch("[1-9][0-9]*", run):
            raise ValueError("invalid run ID")
        date = datetime.fromisoformat(created).astimezone(timezone.utc).strftime("%Y%m%d")
        version = f"{base}-nightly.{date}.{run}"
        versions = {
            "deb_rpm": f"{base}~nightly.{date}.{run}",
            "arch": f"{base}alpha{date}.{run}",
            "alpine": f"{base}_alpha{date}_alpha{run}",
            "freebsd": f"{base}.a{date}.{run}",
        }
    return dict(versions, version=version, diagnostic=f"{version}+{commit[:12]}", commit=commit)


if __name__ == "__main__":
    env = os.environ
    manifest = tomllib.loads(Path("Cargo.toml").read_text())
    identity = resolve(
        manifest["workspace"]["package"]["version"], env["RELEASE_TAG"],
        env.get("PATHCHORD_VERSION"), subprocess.check_output(["git", "tag"], text=True).splitlines(),
        env["CREATED_AT"], env["GITHUB_RUN_ID"], subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
    )
    for key, value in identity.items():
        print(f"{key}={value}")
