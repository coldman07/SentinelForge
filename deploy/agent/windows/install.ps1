#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][ValidatePattern('^https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?/v1/events$')][string]$GatewayUrl,
    [Parameter(Mandatory)][string]$IdentityDir
)
$ErrorActionPreference = 'Stop'
if (![Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell.' }
$service = 'SentinelForgeWindowsSensor'
$root = Join-Path $env:ProgramFiles 'SentinelForge Agent'
$exe = 'sentinelforge-windows-sensor.exe'
if ((Get-Service $service -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $root)) {
    throw 'Existing sensor or install directory. Refusing to overwrite.'
}
$identity = (Resolve-Path -LiteralPath $IdentityDir).Path
$settings = @{
    SF_GATEWAY_URL = $GatewayUrl
    SF_MTLS_REQUIRED = 'true'
    SF_GATEWAY_CA_FILE = "$identity\ca.crt"
    SF_GATEWAY_CERT_FILE = "$identity\agent.crt"
    SF_GATEWAY_KEY_FILE = "$identity\agent.key"
}
# The probe inherits only this process's temporary settings. SCM receives
# independent service-scoped settings below, never machine-wide variables.
$previous = @{}
try {
    foreach ($key in $settings.Keys) {
        $previous[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
        [Environment]::SetEnvironmentVariable($key, $settings[$key], 'Process')
    }
    & "$PSScriptRoot\$exe" --check
    if ($LASTEXITCODE) { throw 'Mainframe rejected this agent or could not be reached.' }
} finally {
    foreach ($key in $previous.Keys) { [Environment]::SetEnvironmentVariable($key, $previous[$key], 'Process') }
}
New-Item -ItemType Directory -Path $root | Out-Null
& icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE) { throw 'Could not restrict the agent directory to SYSTEM and Administrators.' }
Copy-Item -LiteralPath "$PSScriptRoot\$exe" -Destination $root
Copy-Item -LiteralPath "$PSScriptRoot\sf-update.exe","$PSScriptRoot\agent.json","$PSScriptRoot\release.pub" -Destination $root
& "$root\sf-update.exe" check-installed
if ($LASTEXITCODE) { throw 'Installed sensor failed the release integrity check.' }
$settings.SF_AGENT_PIN_FILE = "$root\agent.json"
$settings.SF_SPOOL_PATH = "$root\outbox.db"
foreach ($key in 'SF_GATEWAY_CA_FILE', 'SF_GATEWAY_CERT_FILE', 'SF_GATEWAY_KEY_FILE') {
    Copy-Item -LiteralPath $settings[$key] -Destination $root
    $settings[$key] = Join-Path $root (Split-Path $settings[$key] -Leaf)
}
New-Service -Name $service -BinaryPathName "`"$root\$exe`" --service" -StartupType Manual `
    -DisplayName 'SentinelForge Windows Sensor' -Description 'Collects Windows kernel ETW and Security log events.' | Out-Null
# Give SYSTEM and administrators management rights and authenticated users
# read-only status queries. Keep administrative stop and uninstall available.
& sc.exe sdset $service 'D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCSWLORC;;;AU)' | Out-Null
if ($LASTEXITCODE) { throw 'Could not set the service access policy.' }
$values = @($settings.Keys | ForEach-Object { "$_=$($settings[$_])" })
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$service" -Name Environment `
    -PropertyType MultiString -Value $values | Out-Null
& "$PSScriptRoot\harden-service.ps1" -ServiceName $service
Start-Service $service
Set-Service $service -StartupType Automatic
Get-Service $service
