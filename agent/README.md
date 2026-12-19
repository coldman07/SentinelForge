# Rust endpoint agent

For independent Windows and Linux service packages, per-host certificates and
installation checks, follow the [agent deployment guide](../deploy/README.md).

The first Rust slice is the platform-neutral process-start event model in
`core/`. Its fields follow the versioned Protobuf contract in
`../proto/events/v1/event.proto`.

The Linux Aya sensor is under `sensors-linux/`. It correlates
`sys_enter_execve` and `sys_exit_execve` to report successful process starts,
converts them into the shared event model, observes successful `openat` calls
as file events, and reports successful synchronous IPv4/IPv6 `connect` calls.

The initial Windows sensor is under `sensors-windows/`. It consumes process
start events from `Microsoft-Windows-Kernel-Process` and file create/delete
events from the kernel File I/O ETW provider, then POSTs shared JSON events to
the gateway. Process events include PID, image path, command line when
available, and parent PID. File events include the path as reported by ETW,
which may use a Windows device path rather than a drive letter. The ETW
sessions require an elevated Windows terminal. The sensor also reports
outbound TCP connects, accepted TCP connections, and UDP sends/receives with
local and remote addresses/ports for IPv4 and IPv6. File and network events
include process identity when ETW provides a PID already observed by the
process sensor. File writes include the ETW-reported byte count and are linked
to paths through a bounded file-object cache. The sensor also subscribes to
Security log events 4624 and 4625 for
successful and failed logons; its service account must have permission to read
that channel. Configure `SF_GATEWAY_URL` to point at the gateway; it defaults
to `http://127.0.0.1:8080/v1/events`.
ETW and eBPF use a 4,096-event memory queue feeding a separate SQLite writer.
The service installers configure a private `SF_SPOOL_PATH` for offline delivery;
foreground runs without a path use an in-memory outbox. The sender replays
unconfirmed events and reports queued, accepted and dropped counts to the
mainframe. See the deployment guide for capacity and retention limits.

Run the current core checks from this directory with:

```sh
cargo test
```

Build the Linux-only eBPF sensor from a Linux host with the Aya nightly toolchain
and `bpf-linker`; see `sensors-linux/README.md` for prerequisites and scope.

For foreground lab use, build and run the Windows sensor from an elevated
Windows terminal:

```powershell
$env:SF_GATEWAY_URL = "http://127.0.0.1:8080/v1/events"
cargo build -p sentinelforge-windows-sensor
cargo run -p sentinelforge-windows-sensor -- --console
```

The executable also supports the Windows Service Control Manager. Build it in
release mode, then from an elevated PowerShell terminal register the executable
with the SCM:

```powershell
cargo build --release -p sentinelforge-windows-sensor
$sensorExe = (Resolve-Path .\target\release\sentinelforge-windows-sensor.exe).Path
$servicePath = '"' + $sensorExe + '" --service'
sc.exe create SentinelForgeWindowsSensor binPath= $servicePath start= auto
sc.exe start SentinelForgeWindowsSensor
```

Stop or remove it with `sc.exe stop SentinelForgeWindowsSensor` and
`sc.exe delete SentinelForgeWindowsSensor`. The default service account is
LocalSystem, which can read the Security log and start the kernel ETW sessions.
Set `SF_GATEWAY_URL` in the system environment before starting the service when
the gateway is not on the same host.

Plain HTTP is limited to local development. Remote delivery requires
mTLS. Set `SF_MTLS_REQUIRED=true`, use an `https://` `SF_GATEWAY_URL`, and set
`SF_GATEWAY_CA_FILE`, `SF_GATEWAY_CERT_FILE`, and `SF_GATEWAY_KEY_FILE` to the
trusted CA and agent client identity. The gateway must require client
certificates signed by the corresponding CA. Keep the agent private key
restricted to the Windows service identity.

After installing the Windows service, an elevated administrator can run
`deploy/windows/harden-service.ps1` to enable a service SID and restart
recovery. The packaged service also checks its administrator-managed digest
and version pin. See [endpoint upgrades](../deploy/README.md#6-signed-endpoint-upgrades).
The optional [Windows image-load driver](sensors-windows/driver/README.md)
has a separate signing and validation process. Built-in ETW works independently.
