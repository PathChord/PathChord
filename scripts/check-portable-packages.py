"""Exercise the release archive layout without compiling cross-platform binaries."""
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

SCRIPT = Path(__file__).with_name("portable-packages.py")
TARGETS = runpy.run_path(str(SCRIPT))["TARGETS"]


def check(root):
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
            stem = f"pathchord-1.2.3-{platform}-{arch}"
            expected[stem + (".zip" if windows else ".tar.gz")] = (stem, files)

    command = [sys.executable, SCRIPT, root, output, "1.2.3"]
    subprocess.run(command, check=True)
    assert set(expected) == {p.name for p in output.iterdir()}
    for archive, (stem, files) in expected.items():
        shutil.unpack_archive(output / archive, root / "check")
        folder = root / "check" / stem
        assert {p.name: p.read_text() for p in folder.iterdir()} == files
        if archive.endswith(".tar.gz"):
            assert all(p.stat().st_mode & 0o111 for p in folder.glob("pathchord*"))

    # Neither a partial target nor a prior target's CLI can silently pass.
    name = "pathchord-egress-x86_64-pc-windows-msvc"
    shutil.unpack_archive(root / (name + ".zip"), root)
    (root / name / "pathchordctl.exe").write_text("different")
    shutil.make_archive(str(root / name), "zip", root, name)
    result = subprocess.run(command, capture_output=True, text=True)
    assert result.returncode and "inconsistent pathchordctl.exe" in result.stderr
    print(f"Verified {len(expected)} portable targets and rejected a mismatched CLI")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        check(Path(work))
