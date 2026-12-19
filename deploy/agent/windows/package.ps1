$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$release = Join-Path $root 'release'
New-Item -ItemType Directory -Force -Path $release | Out-Null
$previous = $env:CARGO_ENCODED_RUSTFLAGS
try {
    $env:CARGO_ENCODED_RUSTFLAGS = "--remap-path-prefix=$root=/src" + [char]31 + "--remap-path-prefix=$env:USERPROFILE=/builder"
    cargo build --quiet --manifest-path "$root\agent\Cargo.toml" --target-dir "$root\agent\target" --target x86_64-pc-windows-msvc --locked --release -p sentinelforge-windows-sensor
    if ($LASTEXITCODE) { throw 'Windows agent build failed' }
} finally {
    $env:CARGO_ENCODED_RUSTFLAGS = $previous
}
$exe = "$root\agent\target\x86_64-pc-windows-msvc\release\sentinelforge-windows-sensor.exe"
$output = "$root\agent\target\update"
New-Item -ItemType Directory -Force -Path $output | Out-Null
Push-Location "$root\gateway"
try {
    go build -trimpath -ldflags="-s -w" -o "$output\sf-update.exe" ./cmd/update-verify
    if ($LASTEXITCODE) { throw 'Windows updater build failed' }
} finally {
    Pop-Location
}
$record = [ordered]@{
    version = (Get-Content -LiteralPath "$root\agent\VERSION" -Raw).Trim()
    sha256 = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
}
$record | ConvertTo-Json -Compress | Set-Content -LiteralPath "$output\agent.json" -Encoding Ascii
Compress-Archive -LiteralPath $exe, "$output\sf-update.exe", "$output\agent.json", "$root\deploy\release.pub", `
    "$root\LICENSE", "$root\deploy\README.md", "$PSScriptRoot\install.ps1", "$root\deploy\windows\harden-service.ps1" `
    -DestinationPath "$release\sentinelforge-agent-windows-x86_64.zip" -Force
