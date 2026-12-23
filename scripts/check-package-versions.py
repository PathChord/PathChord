#!/usr/bin/env python3
"""Exercise package version resolution from a checkout and standalone source recipes."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from package_version import resolve


def check_channels():
    def build(tag="", override="", run="123", tags=("v0.4.1",)):
        return resolve("0.4.2", tag, override, tags, "2026-06-16T01:00:00+02:00", run, "a" * 40)

    assert build("v0.4.2")["version"] == build("0.4.2")["version"] == "0.4.2"
    nightly = build()
    assert nightly["diagnostic"] == "0.4.2-nightly.20260615.123+aaaaaaaaaaaa"
    assert nightly == build(run="123")
    assert build(run="124")["version"] == "0.4.2-nightly.20260615.124"
    for key in ("deb_rpm", "arch", "freebsd", "alpine"):
        series = ["0.4.1", build(run="9999999999")[key], build(run="10000000000")[key], "0.4.2"]
        for before, after in zip(series, series[1:]):
            if key == "deb_rpm" and shutil.which("dpkg"):
                subprocess.run(["dpkg", "--compare-versions", before, "lt", after], check=True)
            if key == "deb_rpm" and shutil.which("rpm"):
                expression = f'%{{lua:print(rpm.vercmp("{before}", "{after}"))}}'
                assert subprocess.check_output(["rpm", "--eval", expression], text=True).strip() == "-1"
            if key == "arch" and shutil.which("vercmp"):
                assert subprocess.check_output(["vercmp", before, after], text=True).strip() == "-1"
            if key == "alpine" and shutil.which("apk"):
                assert subprocess.check_output(["apk", "version", "-t", before, after], text=True).strip() == "<"
            if key == "freebsd" and os.name == "posix" and os.uname().sysname == "FreeBSD" and shutil.which("pkg"):
                assert subprocess.check_output(["pkg", "version", "-t", before, after], text=True).strip() == "<"
    for args in (dict(override="1.0.0"), dict(tag="v0.4.1"), dict(tags=["0.4.2"]),
                 dict(tags=["v0.10.0"]), dict(run="01")):
        try:
            build(**args)
        except ValueError:
            continue
        raise AssertionError(args)


ROOT = Path(__file__).resolve().parents[1]


def check(command, directory, expected, **environment):
    env = dict(os.environ, PATHCHORD_VERSION='', PATHCHORD_ROLE='ingress')
    env.pop('VERSION', None)
    env.update(environment)
    result = subprocess.run(command, cwd=directory, env=env, capture_output=True, text=True)
    if expected is None:
        if result.returncode == 0:
            raise AssertionError(f'{command} accepted an invalid or missing version')
    elif result.returncode or result.stdout.strip() != expected:
        raise AssertionError(f'{command}: {result.stdout}{result.stderr}')


def main():
    check_channels()
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        checkout = directory / 'checkout with spaces'
        packaging = checkout / 'packaging'
        shutil.copytree(ROOT / 'packaging', packaging)
        manifest = checkout / 'Cargo.toml'
        commands = [[packaging / 'version.sh'], ['make', '-s', '-C', packaging, 'version']]
        if shutil.which('pwsh'):
            commands.append(['pwsh', '-NoProfile', '-File', packaging / 'windows/version.ps1'])
        for quote in ('"', "'"):
            manifest.write_text(
                '[package]\nversion = "8.0.0"\n[workspace.package] # release\n'
                f'version = {quote}2.3.4{quote} # workspace version\n'
            )
            for command in commands:
                check(command, directory, '2.3.4')
                check(command, directory, '4.5.6', PATHCHORD_VERSION='4.5.6')
                check(command, directory, None, PATHCHORD_VERSION='../invalid')
        check(['make', '-s', '-C', packaging, 'version', 'VERSION=5.6.7'], directory,
              '5.6.7', PATHCHORD_VERSION='4.5.6')

        for recipe, shell in [('arch/PKGBUILD', 'bash'), ('alpine/APKBUILD', 'sh')]:
            for location in (packaging / recipe, directory / Path(recipe).name):
                standalone = location.parent == directory
                if standalone:
                    shutil.copyfile(packaging / recipe, location)
                command = [shell, '-ec', '. "$1"; printf "%s %s\\n" "$pkgver" "$pkgname"', shell, location]
                for role in ('ingress', 'egress'):
                    env = dict(APKBUILD=str(location), PATHCHORD_ROLE=role)
                    check(command, directory, None if standalone else f'2.3.4 pathchord-{role}d', **env)
                    check(command, directory, f'4.5.6 pathchord-{role}d', PATHCHORD_VERSION='4.5.6', **env)
                    check(command, directory, None, PATHCHORD_VERSION='../invalid', **env)


if __name__ == '__main__':
    main()
