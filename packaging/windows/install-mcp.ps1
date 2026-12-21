#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $Executable,
    [Parameter(Mandatory)][string] $StateDirectory,
    [Parameter(Mandatory)][string] $Listen
)
$ErrorActionPreference = 'Stop'
$binary = (Resolve-Path -LiteralPath $Executable).ProviderPath
$root = (Resolve-Path -LiteralPath $StateDirectory).ProviderPath
$match = [regex]::Match($Listen, '^(?:\[([^\]]+)\]|([^:]+)):(\d+)$')
if (-not $match.Success) { throw 'Expected IP:port.' }
$ip = [System.Net.IPAddress]::Parse($match.Groups[1].Value + $match.Groups[2].Value)
$endpoint = [System.Net.IPEndPoint]::new($ip, [int]$match.Groups[3].Value)
if ($endpoint.Port -eq 0 -or $endpoint.Address.Equals([System.Net.IPAddress]::Any) -or
    $endpoint.Address.Equals([System.Net.IPAddress]::IPv6Any)) {
    throw 'Specify a concrete local address and a nonzero port.'
}
if (Get-Service PathChordMcp -ErrorAction SilentlyContinue) {
    throw 'PathChordMcp already exists.'
}
foreach ($file in 'mcp-key.pem','mcp-cert.pem') {
    if (-not (Test-Path -LiteralPath (Join-Path $root $file) -PathType Leaf)) {
        throw "Missing $file"
    }
}
# Use a dedicated state directory prepared by the administrator. Never
# change ACLs on the desktop directory or grant access to interactive files.
$command = '"{0}" --mcp-service "{1}" {2}' -f $binary, $root, $endpoint
New-Service -Name PathChordMcp -BinaryPathName $command -StartupType Manual | Out-Null
try {
    & sc.exe config PathChordMcp obj= 'NT AUTHORITY\LocalService' start= auto
    if ($LASTEXITCODE -ne 0) { throw 'Could not configure LocalService.' }
    Start-Service PathChordMcp
} catch {
    & sc.exe delete PathChordMcp
    throw
}
