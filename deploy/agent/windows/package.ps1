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
Compress-Archive -LiteralPath $exe, "$root\LICENSE", "$root\deploy\README.md", "$PSScriptRoot\install.ps1", "$root\deploy\windows\harden-service.ps1" `
    -DestinationPath "$release\sentinelforge-agent-windows-x86_64.zip" -Force
