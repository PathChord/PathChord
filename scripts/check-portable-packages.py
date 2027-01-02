"""Exercise the release archive layout without compiling cross-platform binaries."""
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

from download_summary import hosted_inventory, summary
from nightly_assets import obsolete

SCRIPT = Path(__file__).with_name("portable-packages.py")
TARGETS = runpy.run_path(str(SCRIPT))["TARGETS"]


def check_downloads(output, version):
    for arch in ("x86_64", "aarch64"):
        for role in ("ingress", "egress"):
            (output / f"pathchord-{version}-windows-{arch}-{role}-setup.exe").write_bytes(b"PE")
    (output / "pathchord-ingressd_1.2.3-1_amd64.deb").write_bytes(b"deb")
    subprocess.run(["bash", "-ec", "sha256sum pathchord-* > SHA256SUMS; sha256sum --quiet -c SHA256SUMS"],
                   cwd=output, check=True)
    files = {p.name for p in output.iterdir()}
    rows = [f"{name}\t{i}" for i, name in enumerate(sorted(files))]
    rows.extend(["internal-other\t50", "earlier.zip\t51", "SHA256SUMS\t99"])
    early = [row for row in rows if not row.startswith("SHA256SUMS\t")]
    snapshots = iter([early, rows])
    waits = []
    actual = hosted_inventory(files, "test", lambda *a, **kw: "\n".join(next(snapshots)), waits.append)
    assert actual == rows and waits == [2]
    try:
        hosted_inventory(files, "test", lambda *a, **kw: "\n".join(early), waits.append)
    except SystemExit as error:
        assert "SHA256SUMS" in str(error)
    else:
        raise AssertionError("incomplete artifact inventory accepted")
    links = "\n".join(summary(files, actual, "run"))
    assert "internal-" not in links and "earlier" not in links
    assert "[SHA256SUMS](run/artifacts/99)" in links
    assert links.count("](run/artifacts/") == len(files)
    if "-nightly." in version:
        skipped = f"pathchord-{version}-macos-x86_64-portable.tar.gz"
        old = "pathchord-1.2.2-linux-aarch64.tar.gz"
        release = dict(isPrerelease=True, body="https://github.com/org/repo/actions/runs/122",
                       assets=[dict(name=name) for name in files | {old, "manual.txt"}])
        assert set(obsolete(release, version, files - {skipped})) == {old, skipped}
        release["body"] = "/actions/runs/124"
        try:
            list(obsolete(release, version, files))
        except ValueError:
            return
        raise AssertionError("stale run accepted")


def check(root, version):
    output = root / "dist"
    expected = {}
    for platform, targets in TARGETS.items():
        windows = platform == "windows"
        ext = ".exe" if windows else ""
        for target in targets:
            arch = target.split("-")[0]
            files = {"LICENSE": "license", "pathchordctl" + ext: target}
            for role in ("ingress", "egress"):
                name = f"pathchord-{role}-{target}"
                folder = root / name
                folder.mkdir()
                daemon = f"pathchord-{role}d{ext}"
                for filename in ("LICENSE", "pathchordctl" + ext, daemon):
                    (folder / filename).write_text("license" if filename == "LICENSE" else target)
                if windows and role == "ingress":
                    for filename in ("wintun.dll", "Wintun-LICENSE.txt"):
                        (folder / filename).write_text(target)
                        files[filename] = target
                files[daemon] = target
                shutil.make_archive(str(folder), "zip" if windows else "gztar", root, name)
                shutil.rmtree(folder)
            if platform in ("linux", "windows") and arch in ("x86_64", "aarch64"):
                gui = root / f"gui-{platform}-{arch}" / ("pathchord-desktop" + ext)
                gui.parent.mkdir()
                gui.write_text(target)
                files[gui.name] = target
            stem = f"pathchord-{version}-{platform}-{arch}-portable"
            expected[stem + (".zip" if windows else ".tar.gz")] = (stem, files)

    command = [sys.executable, SCRIPT, root, output, version]
    subprocess.run(command, check=True)
    assert set(expected) == {p.name for p in output.iterdir()}
    for archive, (stem, files) in expected.items():
        shutil.unpack_archive(output / archive, root / "check")
        folder = root / "check" / stem
        assert {p.name: p.read_text() for p in folder.iterdir()} == files
        if archive.endswith(".tar.gz"):
            assert all(p.stat().st_mode & 0o111 for p in folder.glob("pathchord*"))

    check_downloads(output, version)

    # Neither a partial target nor a prior target's CLI can silently pass.
    name = "pathchord-egress-x86_64-pc-windows-msvc"
    shutil.unpack_archive(root / (name + ".zip"), root)
    (root / name / "pathchordctl.exe").write_text("different")
    shutil.make_archive(str(root / name), "zip", root, name)
    result = subprocess.run(command, capture_output=True, text=True)
    assert result.returncode and "inconsistent pathchordctl.exe" in result.stderr
    print(f"Verified {len(expected)} portable targets and rejected a mismatched CLI")


if __name__ == "__main__":
    for version in ("1.2.3", "1.2.3-nightly.20260615.123"):
        with tempfile.TemporaryDirectory() as work:
            check(Path(work), version)
