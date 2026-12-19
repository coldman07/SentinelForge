# Optional Windows kernel image provider

The Windows service uses built-in ETW providers by default. The optional x64 WDM driver reports subsequent kernel image loads using `PsSetLoadImageNotifyRoutine` and TraceLogging. The service subscribes to `SentinelForge-Kernel-Image` and emits `service` events with action `driver_load`. `service.executable_path` is the kernel-reported path, possibly missing or truncated at 511 UTF-16 code units. The name is derived from that path. The driver never exports a kernel address. This is observational telemetry: a load notification does not establish whether a driver initialized successfully, is signed, or is trustworthy.

Build with the x64 Visual C++ tools, matching WDK and SDK headers and libraries:

```powershell
.\agent\sensors-windows\driver\build.ps1 -KitsRoot 'C:\Program Files (x86)\Windows Kits\10' -Version 10.0.26100.0
```

For an isolated build, `Microsoft.Windows.WDK.x64` and `Microsoft.Windows.SDK.CPP` NuGet packages at `10.0.26100.6584` supply the matching `c\Include` and `c\Lib` trees. Point `-KitsRoot` to their combined `c` directory. The build produces an **unsigned** SYS and demand-start INF under `agent/target/driver/`. Never distribute these build outputs as a signed package.

Release gates: validate the INF and catalog using the WDK, review the source and driver verifier results on dedicated Windows test VMs, complete applicable HLK/Hardware Dev Center signing, and verify the returned package with `signtool verify /kp`. Test on a Secure Boot and memory integrity enabled target, including callback removal and repeated start/stop, before approval. This repository contains no production signing identity. Agent installers do not register, load or require this driver. Driver telemetry and endpoint access controls are separate features; administrators retain the ability to stop and remove the service.
