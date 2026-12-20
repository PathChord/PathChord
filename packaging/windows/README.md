# Windows role package

Build the selected profile from a Windows PowerShell prompt with Rust and NSIS:

```powershell
pwsh -File packaging\windows\build.ps1 -Role ingress -GuiBinary .\desktop\src-tauri\target\release\pathchord-desktop.exe -WinSW .\WinSW-x64.exe
pwsh -File packaging\windows\build.ps1 -Role egress
```

Windows Ingress Setup and Portable include the matching Wintun 0.14.1 DLL and
its redistribution license. Build with Python 3.11 or newer and the locked
Cargo dependency cache, or place the verified DLL and Wintun-LICENSE.txt
beside the prebuilt Ingress executable. TUN still requires device permissions.

Each installer contains one role. The Ingress client requires WebView2.
Build the GUI first with the [desktop prerequisites](../../docs/guides/deployment.md#build-from-source)
and use a WinSW binary appropriate for the target. `-SkipBuild -DaemonBinary <path>
-CtlBinary <path>` uses matching prebuilt Windows executables. The installer
name includes the selected role and Cargo workspace version.

The installer rejects a conflicting installed role before stopping services,
writing files or changing ACLs. To change roles, uninstall the current profile
and run the other installer. `%ProgramData%\PathChord` operator configuration,
identity, credential and authorization state is preserved on removal.

Ingress Setup installs the current user's desktop client, CLI and private
daemon without elevation. The optional service component includes a pinned
WinSW build and its license. Select it on the components page or pass
`/S /Service` for unattended selection. UAC approval is still required. The
service has a separate machine uninstaller and starts manually. Removing
the per-user client leaves that service and its state intact.

For Egress obtain and audit an approved WinSW binary, copy it to `%ProgramFiles%\PathChord\winsw.exe`, then
register the selected role from an elevated PowerShell prompt:

```powershell
Set-Location "$env:ProgramFiles\PathChord\services"
.\install-service.ps1 -Action Install
```

The registration script reads the selected `role.txt`, registers only that
service, and applies ACLs for its restricted virtual account, SYSTEM and
Administrators. The service account can read its configuration and modify its
own data, credentials and logs. Ordinary users cannot access private state.

Before starting Egress, provision
`%ProgramData%\PathChord\data\egress\egress.key.json` and configure its
loopback default for the intended interface. Start the selected service with
`Start-Service PathChordEgressd` or `Start-Service PathChordIngressd`.
Upgrades stop the selected active service before replacing binaries and restore
it after ACL preparation; the existing configuration and identities are retained.
The uninstaller stops and unregisters only the selected WinSW wrapper.

Each role executable owns shutdown through its console/control signals. WinSW
supplies the Service Control Manager bridge and restart policy. Windows TUN
requires native device authorization for the selected Ingress service account;
explicit HTTP/SOCKS listeners require no administrator service account.
