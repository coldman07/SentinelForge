param(
    [string]$KitsRoot = "${env:ProgramFiles(x86)}\Windows Kits\10",
    [string]$Version = '10.0.26100.0'
)
$ErrorActionPreference = 'Stop'
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Install Visual Studio C++ x64 build tools.' }
$tools = Join-Path $vs 'VC\Tools\MSVC'
$msvc = Get-ChildItem $tools -Directory | Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
$bin = Join-Path $msvc.FullName 'bin\Hostx64\x64'
$inc = Join-Path $KitsRoot "Include\$Version"
$lib = Join-Path $KitsRoot "Lib\$Version\km\x64"
foreach ($file in "$inc\km\ntddk.h","$inc\shared\TraceLoggingProvider.h","$lib\ntoskrnl.lib") {
    if (!(Test-Path -LiteralPath $file)) { throw "Missing WDK/SDK file: $file" }
}
$out = Join-Path $PSScriptRoot '..\..\target\driver'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$obj = Join-Path $out 'SentinelForgeImage.obj'
$image = Join-Path $out 'SentinelForgeImage.sys'
& "$bin\cl.exe" /nologo /c /kernel /GS /guard:cf /O2 /W4 /WX /Zp8 /Zl /Oi /TC `
    /D_AMD64_ /DAMD64 /D_WIN64 /D_WIN32_WINNT=0x0A00 /DNTDDI_VERSION=0x0A000000 `
    "/I$inc\km" "/I$inc\km\crt" "/I$inc\shared" "/I$($msvc.FullName)\include" `
    "/Fo$obj" "$PSScriptRoot\SentinelForgeImage.c"
if ($LASTEXITCODE) { throw 'Driver compilation failed' }
& "$bin\link.exe" /nologo /driver /subsystem:native,10.00 /machine:x64 /nodefaultlib `
    /entry:GsDriverEntry /guard:cf /dynamicbase /nxcompat /integritycheck /release /opt:ref /opt:icf `
    "/out:$image" $obj "$lib\ntoskrnl.lib" "$lib\bufferoverflowfastfailk.lib"
if ($LASTEXITCODE) { throw 'Driver link failed' }
Copy-Item -LiteralPath "$PSScriptRoot\SentinelForgeImage.inf" -Destination $out
Write-Host "Unsigned build for validation: $image"
