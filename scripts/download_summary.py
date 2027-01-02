"""Link only the files in the current distribution, ignoring earlier attempts."""
import os
from pathlib import Path
import subprocess
import sys
import time


def hosted_inventory(files, api, fetch=subprocess.check_output, sleep=time.sleep):
    """Wait for completed uploads to appear in the run's paginated inventory."""
    command = ["gh", "api", "--paginate", api, "--jq", ".artifacts[] | [.name, .id] | @tsv"]
    for delay in (0, 2, 4, 8, 16, 30):
        if delay:
            sleep(delay)
        try:
            rows = fetch(command, text=True, timeout=60).splitlines()
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            if delay == 30:
                raise
            continue
        missing = set(files) - {row.split("\t", 1)[0] for row in rows}
        if not missing:
            return rows
    raise SystemExit("Missing uploaded artifacts: " + ", ".join(sorted(missing)))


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
    api = f"repos/{env['GITHUB_REPOSITORY']}/actions/runs/{env['GITHUB_RUN_ID']}/artifacts?per_page=100"
    rows = Path(sys.argv[2]).read_text().splitlines() if len(sys.argv) > 2 else hosted_inventory(files, api)
    print("\n".join(summary(files, rows, url)))
