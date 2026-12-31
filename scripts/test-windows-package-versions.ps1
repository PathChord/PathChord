# Exercise the real build script and PE metadata without installing the fixtures.
[CmdletBinding()]
param([Parameter(Mandatory = $true)] [string] $MakeNSIS)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$build = Join-Path $PSScriptRoot '..\packaging\windows\build.ps1'
$work = Join-Path ([IO.Path]::GetTempPath()) ("pc-pe-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
$epoch = [datetime]'2000-01-01'
$last = $epoch.AddDays(65534).ToString('yyyyMMdd')
$overflow = $epoch.AddDays(65535).ToString('yyyyMMdd')
$fixture = Join-Path $PSHOME 'pwsh.exe'
$arguments = @{
    Role = 'egress'
    SkipBuild = $true
    MakeNSIS = $MakeNSIS
    OutputDirectory = $work
    DaemonBinary = $fixture
    CtlBinary = $fixture
}
try {
    foreach ($case in @(
        @('0.0.0-nightly.20000101.1', '0.0.0.0'),
        @("65535.65535.65535-nightly.$last.9999999999", '65535.65535.65535.65534'),
        @("65535.65535.65535-nightly.$last.10000000000", '65535.65535.65535.65534'),
        @('65535.65535.65535', '65535.65535.65535.65535')
    )) {
        $version = $case[0]
        & $build @arguments -Version $version | Out-Null
        $path = Join-Path $work "pathchord-$version-windows-x86_64-egress-setup.exe"
        $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
        $numeric = @($info.ProductMajorPart, $info.ProductMinorPart, $info.ProductBuildPart, $info.ProductPrivatePart) -join '.'
        if ($numeric -ne $case[1] -or $info.ProductVersion -cne $version -or $info.FileVersion -cne $version) {
            throw "Incorrect PE version for $version ($numeric, $($info.ProductVersion), $($info.FileVersion))"
        }
    }
    foreach ($version in @('65536.0.0', '0.65536.0', '0.0.65536', '1.0.0-nightly.19991231.1',
        "1.0.0-nightly.$overflow.1", '1.0.0-nightly.20260229.1')) {
        $rejected = $false
        try {
            & $build @arguments -Version $version | Out-Null
        } catch {
            $rejected = $true
        }
        if (-not $rejected -or (Test-Path (Join-Path $work "pathchord-$version-windows-x86_64-egress-setup.exe"))) {
            throw "Unexpected acceptance of $version"
        }
    }
    Write-Host 'Windows package version boundaries passed'
} finally {
    Remove-Item -Recurse -Force -LiteralPath $work
}
