#!/usr/bin/env python3
"""Stage, pull and promote the same pair of GHCR indexes."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROLES = ("egress", "ingress")
ARCHES = ("amd64", "arm64")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
VERSION = re.compile(r"v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def repository(role):
    return f"{os.environ['REGISTRY']}-{role}"


def inspect(ref):
    return json.loads(run("docker", "buildx", "imagetools", "inspect", "--raw", ref))


def platforms(index):
    entries = index["manifests"]
    result = {}
    for item in entries:
        platform = item["platform"]
        if platform["os"] != "linux" or not DIGEST.fullmatch(item["digest"]):
            raise ValueError("invalid platform descriptor")
        result[platform["architecture"]] = item["digest"]
    if len(entries) != len(ARCHES) or set(result) != set(ARCHES) or len(set(result.values())) != len(ARCHES):
        raise ValueError("expected exactly two distinct amd64 and arm64 manifests")
    return result


def stage():
    for role in ROLES:
        base = repository(role)
        tag = f"{base}:{os.environ['CANDIDATE']}"
        with tempfile.TemporaryDirectory() as tmp:
            metadata = Path(tmp, "index.json")
            subprocess.run([
                "docker", "buildx", "imagetools", "create", "--metadata-file", metadata,
                "--tag", tag, *(f"{tag}-{arch}" for arch in ARCHES),
            ], check=True)
            digest = json.loads(metadata.read_text())["containerimage.descriptor"]["digest"]
        if not DIGEST.fullmatch(digest):
            raise ValueError("invalid registry digest")
        children = platforms(inspect(f"{base}@{digest}"))
        print(tag, digest, children, flush=True)
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            print(f"{role}={digest}", file=output)


def candidate(role):
    digest = os.environ[role.upper()]
    if not DIGEST.fullmatch(digest):
        raise ValueError(f"missing or invalid {role} candidate")
    return digest


def pull():
    arch = os.environ["ARCH"]
    for role in ROLES:
        base = repository(role)
        ref = f"{base}@{candidate(role)}"
        child = platforms(inspect(ref))[arch]
        config = inspect(f"{base}@{child}")["config"]["digest"]
        subprocess.run(["docker", "pull", "--platform", f"linux/{arch}", ref], check=True)
        actual = run("docker", "image", "inspect", "-f", "{{.Architecture}} {{.Id}}", ref)
        if actual != f"{arch} {config}":
            raise ValueError(f"{ref} expected {arch} {config}, pulled {actual}")
        labels = json.loads(run("docker", "image", "inspect", "-f", "{{json .Config.Labels}}", ref))
        if (labels["org.opencontainers.image.revision"] != os.environ["REVISION"]
                or labels["org.opencontainers.image.version"] != os.environ["CHANNEL"]):
            raise ValueError("candidate revision or channel mismatch")
        print(f"Verified {ref} linux/{arch} {child}", flush=True)


def version(tag):
    match = VERSION.fullmatch(tag)
    if not match:
        raise ValueError(f"invalid stable version {tag!r}")
    return tuple(map(int, match.groups()))


def plan(channel, digests, tags, image_version=None):
    """Preflight both repositories before writing. Retry only missing updates."""
    if set(digests) != set(ROLES) or not all(DIGEST.fullmatch(d) for d in digests.values()):
        raise ValueError("incomplete candidate set")
    if channel == "edge":
        selected = ["edge"]
        if image_version:
            from package_version import NIGHTLY
            if not NIGHTLY.fullmatch(image_version):
                raise ValueError("invalid edge version")
            for role in ROLES:
                if tags[role].get(image_version) not in (None, digests[role]):
                    raise ValueError(f"immutable tag conflict for {role}:{image_version}")
            selected.insert(0, image_version)
        return [(role, tag) for tag in selected for role in ROLES if tags[role].get(tag) != digests[role]]
    current = version(channel)
    exact = channel.removeprefix("v")
    minor = exact.rsplit(".", 1)[0]
    versions = {current}
    for role in ROLES:
        prior = tags[role].get(exact)
        if prior and prior != digests[role]:
            raise ValueError(f"immutable tag conflict for {role}:{exact}")
        versions.update(version(tag) for tag in tags[role] if VERSION.fullmatch(tag))
    selected = [exact]
    if max(v for v in versions if v[:2] == current[:2]) == current:
        selected.append(minor)
    if max(versions) == current:
        selected.append("latest")
    return [(role, tag) for tag in selected for role in ROLES if tags[role].get(tag) != digests[role]]


def promote():
    channel = os.environ["CHANNEL"]
    image_version = os.environ["IMAGE_VERSION"]
    digests = {role: candidate(role) for role in ROLES}
    tags = {}
    for role, digest in digests.items():
        base = repository(role)
        index = inspect(f"{base}@{digest}")
        platforms(index)
        # Listing failures must never be mistaken for an absent exact version.
        names = run("crane", "ls", base).splitlines()
        tracked = {"edge", image_version} if channel == "edge" else {
            channel.removeprefix("v"), channel.removeprefix("v").rsplit(".", 1)[0], "latest"}
        tags[role] = {tag: run("crane", "digest", f"{base}:{tag}") if tag in tracked else None
                      for tag in names}
    updates = plan(channel, digests, tags, image_version)
    for role, tag in updates:
        base = repository(role)
        print(f"{base}:{tag} {tags[role].get(tag)} -> {digests[role]}", flush=True)
        subprocess.run(["crane", "tag", f"{base}@{digests[role]}", tag], check=True)
        if run("crane", "digest", f"{base}:{tag}") != digests[role]:
            raise ValueError(f"promotion verification failed for {role}:{tag}")


if __name__ == "__main__":
    {"stage": stage, "pull": pull, "promote": promote}[sys.argv[1]]()
