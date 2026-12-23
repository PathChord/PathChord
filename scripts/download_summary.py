"""Link only the files in the current distribution, ignoring earlier attempts."""
import os
from pathlib import Path
import sys


def summary(files, artifacts, run_url):
    groups = {"Setup": [], "Portable": [], "Native packages": [], "Checksums": []}
    ids = {}
    for row in artifacts:
        name, artifact_id = row.rstrip().split("\t")
        ids[name] = max(ids.get(name, 0), int(artifact_id))
    for name in sorted(files):
        if name == "SHA256SUMS":
            group = "Checksums"
        elif name.endswith("-setup.exe"):
            group = "Setup"
        elif name.endswith(("-portable.zip", "-portable.tar.gz")):
            group = "Portable"
        elif name.endswith((".deb", ".rpm", ".apk", ".pkg", ".rsa.pub")) or ".pkg.tar." in name:
            group = "Native packages"
        else:
            raise ValueError(f"unexpected public asset {name}")
        groups[group].append(f"- [{name}]({run_url}/artifacts/{ids[name]})")
    for title, links in groups.items():
        if not links:
            raise ValueError(f"missing download group {title}")
        yield f"### {title}\n"
        yield from links
        yield ""


if __name__ == "__main__":
    env = os.environ
    url = f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/actions/runs/{env['GITHUB_RUN_ID']}"
    files = [path.name for path in Path(sys.argv[1]).iterdir()]
    print("\n".join(summary(files, Path(sys.argv[2]).read_text().splitlines(), url)))
