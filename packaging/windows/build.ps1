[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('ingress', 'egress')]
    [string] $Role,
    [string] $Target = 'x86_64-pc-windows-msvc',
    [string] $Cargo = 'cargo',
    [string] $MakeNSIS = 'makensis',
    [string] $Version = $env:PATHCHORD_VERSION,
    [string] $DaemonBinary = '',
    [string] $CtlBinary = '',
    [string] $GuiBinary = $env:PATHCHORD_GUI_BINARY,
    [string] $WinSW = $env:PATHCHORD_WINSW,
    [string] $OutputDirectory = '',
    [switch] $ServiceFixture,
    [switch] $SkipBuild
)
$ErrorActionPreference = 'Stop'
$Role = $Role.ToLowerInvariant()
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$name = "pathchord-${Role}d"
$Version = & (Join-Path $PSScriptRoot 'version.ps1') -Version $Version
if (-not $SkipBuild -and [string]::IsNullOrWhiteSpace($DaemonBinary)) {
    $manifest = Join-Path $repoRoot 'Cargo.toml'
    & $Cargo build --manifest-path $manifest --locked --release --target $Target -p $name --bin $name
    if ($LASTEXITCODE -ne 0) { throw "Failed to build $name." }
    & $Cargo build --manifest-path $manifest --locked --release --target $Target -p pathchordctl --bin pathchordctl
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build pathchordctl.' }
}
if ([string]::IsNullOrWhiteSpace($DaemonBinary)) { $DaemonBinary = "target\$Target\release\$name.exe" }
if ([string]::IsNullOrWhiteSpace($CtlBinary)) { $CtlBinary = "target\$Target\release\pathchordctl.exe" }
foreach ($variable in @('DaemonBinary', 'CtlBinary')) {
    $path = (Get-Variable -Name $variable).Value
    if (-not [IO.Path]::IsPathRooted($path)) { $path = Join-Path $repoRoot $path }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing binary: $path" }
    Set-Variable -Name $variable -Value $path
}
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory = Join-Path $repoRoot 'dist' }
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$arch = $Target.Split('-')[0]
$outputFile = Join-Path $OutputDirectory "pathchord-$Version-windows-$arch-$Role-setup.exe"
$prefix = if ([Environment]::OSVersion.Platform -eq 'Win32NT') { '/D' } else { '-D' }
$defines = @("${prefix}APP_ROLE=$Role", "${prefix}APP_VERSION=$Version",
    "${prefix}DAEMON_BINARY_PATH=$DaemonBinary", "${prefix}CTL_BINARY_PATH=$CtlBinary")
# PE fields are 16-bit. Keep the complete nightly sequence in DisplayVersion.
if ($Version -match '^(\d+)\.(\d+)\.(\d+)(?:-nightly\.(\d{8})\.\d+)?$') {
    $revision = 65535
    if ($Matches[4]) {
        $date = [datetime]::ParseExact($Matches[4], 'yyyyMMdd', $null)
        $revision = ($date - [datetime]'2000-01-01').Days
        if ($revision -lt 0 -or $revision -ge 65535) { throw 'Nightly date outside PE range.' }
    }
    $numeric = @([uint16]$Matches[1], [uint16]$Matches[2], [uint16]$Matches[3], $revision) -join '.'
    $defines += "${prefix}NUMERIC_VERSION=$numeric"
}
$recipe = Join-Path $PSScriptRoot 'pathchord.nsi'
if ($Role -eq 'egress' -or $ServiceFixture) {
    & $MakeNSIS @defines "${prefix}OUTPUT_PATH=$outputFile" $recipe
    if ($LASTEXITCODE -ne 0) { throw 'makensis failed.' }
    return
}
if (!$GuiBinary -or !$WinSW) { throw 'Ingress requires -GuiBinary and -WinSW.' }
$driverDir = Split-Path -Parent $DaemonBinary
if (!(Test-Path -LiteralPath (Join-Path $driverDir 'wintun.dll'))) {
    & python (Join-Path $repoRoot 'scripts/stage-wintun.py') $Target $driverDir
    if ($LASTEXITCODE -ne 0) { throw 'Failed to stage Wintun.' }
}
$hash = switch ($arch) {
    'x86_64' { 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce' }
    'aarch64' { 'f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80' }
    default { throw 'Unsupported Wintun architecture.' }
}
if ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $driverDir 'wintun.dll')).Hash -ne $hash) {
    throw 'Wrong Wintun binary.'
}
$defines += "${prefix}WINTUN_DIR=$driverDir"
$gui = (Resolve-Path -LiteralPath $GuiBinary).Path
$wrapper = (Resolve-Path -LiteralPath $WinSW).Path
$service = Join-Path ([IO.Path]::GetTempPath()) ("pc-service-" + [guid]::NewGuid() + ".exe")
try {
    & $MakeNSIS @defines "${prefix}WINSW_PATH=$wrapper" "${prefix}OUTPUT_PATH=$service" $recipe
    if ($LASTEXITCODE -ne 0) { throw 'Service component build failed.' }
    & $MakeNSIS @defines "${prefix}GUI_BINARY_PATH=$gui" "${prefix}SERVICE_INSTALLER=$service" `
        "${prefix}OUTPUT_PATH=$outputFile" (Join-Path $PSScriptRoot 'ingress.nsi')
    if ($LASTEXITCODE -ne 0) { throw 'Ingress installer build failed.' }
} finally {
    Remove-Item -LiteralPath $service -ErrorAction SilentlyContinue
}
