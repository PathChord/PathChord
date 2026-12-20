# Run interactively from an unelevated desktop in a disposable Windows VM.
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $BinDirectory,
    [Parameter(Mandatory)] [string] $Profile,
    [switch] $ExpectCancel,
    [switch] $AdapterOnly
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or ![Environment]::UserInteractive) {
    throw 'Use an interactive Windows desktop.'
}
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Start this test from a non-elevated shell.'
}
if (!(Get-CimInstance Win32_ComputerSystem).Model.Contains('Q35') -and
    !(Get-CimInstance Win32_ComputerSystem).Manufacturer.Contains('QEMU')) {
    throw 'Use an isolated QEMU Windows test guest.'
}
$prefixes = '0.0.0.0/1','128.0.0.0/1','::/1','8000::/1'
function Get-CaptureRoutes {
    Get-NetRoute -PolicyStore ActiveStore | Where-Object { $_.DestinationPrefix -in $prefixes }
}
function Get-CaptureAdapter {
    Get-NetAdapter -IncludeHidden | Where-Object Name -eq PathChord
}
if ((Get-CaptureAdapter) -or (Get-CaptureRoutes)) { throw 'Use a clean guest.' }
$uplink = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1
$nic = Get-NetAdapter -InterfaceIndex $uplink.InterfaceIndex
$driver = Join-Path $BinDirectory 'wintun.dll'
if ((Get-FileHash $driver).Hash -notin @(
        'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce',
        'f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80')) {
    throw 'Unexpected Wintun driver.'
}
$info = [Diagnostics.ProcessStartInfo]::new()
$info.FileName = Join-Path $BinDirectory 'pathchord-ingressd.exe'
$info.UseShellExecute = $false
$info.RedirectStandardInput = $true
$info.Arguments = '--exit-on-stdin-close -c "' + (Resolve-Path -LiteralPath $Profile).Path + '" --socket \\.\pipe\pc-tun-' + [guid]::NewGuid().ToString('N')
$info.EnvironmentVariables['PATHCHORD_DESKTOP_TUN'] = if ($AdapterOnly) { 'adapter' } else { 'capture' }
$info.EnvironmentVariables['PATHCHORD_DESKTOP_LINKS'] = @{
    mode='system'; primary=$nic.Name; secondary=''
} | ConvertTo-Json -Compress
$child = [Diagnostics.Process]::Start($info)
try {
    $deadline = [DateTime]::UtcNow.AddSeconds(90)
    do {
        Start-Sleep -Milliseconds 300
        $routes = @(Get-CaptureRoutes)
        $adapter = Get-CaptureAdapter
        if ($child.HasExited -or ($adapter -and ($AdapterOnly -or $routes.Count -eq 4))) { break }
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($ExpectCancel) {
        if (!$child.HasExited -or !$child.ExitCode -or $adapter -or $routes.Count) { throw 'Cancellation failed.' }
    } else {
        if ($child.HasExited -or !$adapter) { throw 'Adapter was not created.' }
        if ($AdapterOnly -and $routes.Count) { throw 'Adapter-only changed host routes.' }
        if (!$AdapterOnly -and ($routes.Count -ne 4 -or @($routes | Where-Object InterfaceIndex -ne $adapter.ifIndex).Count)) {
            throw 'Split routes were not installed on the owned interface.'
        }
    }
} finally {
    $child.StandardInput.Close()
    if (!$child.WaitForExit(15000)) { throw 'Owner failed to shut down.' }
    $child.Dispose()
}
for ($i=0; $i -lt 40 -and ((Get-CaptureAdapter) -or (Get-CaptureRoutes)); $i++) { Start-Sleep -Milliseconds 250 }
if ((Get-CaptureAdapter) -or (Get-CaptureRoutes)) { throw 'Temporary network state remained.' }
if (!(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $nic.ifIndex)) { throw 'Default route lost.' }
'PASS desktop TUN lifecycle'
