#!/usr/bin/env python3
"""Compile both NSIS branches with synthetic PE inputs and inspect their payloads.

This is a packaging syntax/inventory check. It does not execute Windows services
or validate production binaries. Native Windows acceptance remains separate.
"""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent


def check_versions(output, fixture):
    command = ['pwsh', '-NoProfile', '-File', ROOT / 'packaging/windows/build.ps1',
               '-SkipBuild', '-ServiceFixture', '-DaemonBinary', fixture,
               '-CtlBinary', fixture, '-OutputDirectory', output]
    for version in ('0.4.2', '0.4.2-nightly.20260615.10000000000', '65535.65535.65535'):
        for role in ('ingress', 'egress'):
            result = subprocess.run(command + ['-Role', role, '-Version', version],
                                    capture_output=True, text=True)
            if result.returncode:
                raise AssertionError(result.stdout + result.stderr)
            assert (output / f'pathchord-{version}-windows-x86_64-{role}-setup.exe').is_file()
    for invalid in ('65536.0.0', '0.4.2-nightly.99991231.123'):
        result = subprocess.run(command + ['-Role', 'egress', '-Version', invalid], capture_output=True)
        assert result.returncode, invalid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    arguments = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='pathchord-nsis-check-') as temporary:
        output = arguments.output.resolve() if arguments.output else Path(temporary)
        output.mkdir(parents=True, exist_ok=True)
        source = output / 'fixture.c'
        source.write_text('int main(void) { return 0; }\n')
        fixture = output / 'fixture.exe'
        subprocess.run(['x86_64-w64-mingw32-gcc', '-Os', str(source), '-o', str(fixture)], check=True)
        for role in ('ingress', 'egress'):
            other = 'egress' if role == 'ingress' else 'ingress'
            installer = output / (role + '-syntax-fixture.exe')
            command = ['makensis', '-WX', '-V2', '-DAPP_ROLE=' + role, '-DAPP_VERSION=0.1.0-nightly.20260615.123', '-DNUMERIC_VERSION=0.1.0.9662',
                       '-DDAEMON_BINARY_PATH=' + str(fixture), '-DCTL_BINARY_PATH=' + str(fixture),
                       '-DOUTPUT_PATH=' + str(installer), str(ROOT / 'packaging/windows/pathchord.nsi')]
            if role == 'ingress':
                (output / 'wintun.dll').write_bytes(fixture.read_bytes())
                (output / 'Wintun-LICENSE.txt').write_text('fixture')
                command.insert(3, '-DWINTUN_DIR=' + str(output))
                command.insert(3, '-DWINSW_PATH=' + str(fixture))
            compiled = subprocess.run(command, check=True, capture_output=True, text=True)
            (output / (role + '-compile.log')).write_text(compiled.stdout + compiled.stderr)
            listing = subprocess.check_output(['7z', 'l', str(installer)], text=True)
            (output / (role + '-inventory.txt')).write_text(listing)
            for required in (f'pathchord-{role}d.exe', f'pathchord-{role}d.xml', f'{role}.yaml', 'pathchordctl.exe'):
                if required not in listing:
                    raise AssertionError('missing selected payload: ' + required)
            for forbidden in (f'pathchord-{other}d.exe', f'pathchord-{other}d.xml', f'{other}.yaml'):
                if forbidden in listing:
                    raise AssertionError('opposite-role payload: ' + forbidden)
            if role == 'ingress':
                client = output / 'unified-ingress.exe'
                subprocess.run(command[:3] + [
                    '-DWINTUN_DIR=' + str(output), '-DAPP_VERSION=0.1.0-nightly.20260615.123', '-DNUMERIC_VERSION=0.1.0.9662', '-DDAEMON_BINARY_PATH=' + str(fixture),
                    '-DCTL_BINARY_PATH=' + str(fixture), '-DAPP_ROLE=ingress', '-DGUI_BINARY_PATH=' + str(fixture),
                    '-DSERVICE_INSTALLER=' + str(installer), '-DOUTPUT_PATH=' + str(client),
                    str(ROOT / 'packaging/windows/ingress.nsi')], check=True)
                inventory = subprocess.check_output(['7z', 'l', str(client)], text=True)
                for name in ('pathchord-desktop.exe', 'pathchord-desktop-ctl.exe',
                             'pathchord-desktop-ingressd.exe', 'service.exe', 'wintun.dll', 'Wintun-LICENSE.txt'):
                    if name not in inventory:
                        raise AssertionError('missing Ingress component: ' + name)
            print(role + ': NSIS syntax and payload branch passed with synthetic PE inputs')
        if shutil.which('pwsh'):
            check_versions(output, fixture)
        missing = subprocess.run(['makensis', '-V2', '-DDAEMON_BINARY_PATH=' + str(fixture),
                                  '-DCTL_BINARY_PATH=' + str(fixture),
                                  str(ROOT / 'packaging/windows/pathchord.nsi')], capture_output=True, text=True)
        if missing.returncode == 0:
            raise AssertionError('NSIS accepted an omitted role')


if __name__ == '__main__':
    main()
