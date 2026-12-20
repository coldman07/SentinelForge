# SentinelForge evaluation

## Linux kernel capture

`linux_vm.py` boots a temporary initramfs with QEMU software emulation, no guest disk, no external network and no host directory mounts. Only the guest runs the privileged sensor. The test verifies actual `execve`, file activity and loopback TCP evidence against known names and a dedicated port. It checks a clean exit after SIGTERM. Use trusted packages and a trusted x86-64 kernel with BPF, syscall tracing, tracefs, built-in networking and initramfs support.

```bash
# Linux build host: QEMU x86, BusyBox, cpio, binutils, glibc and Python 3.11+
python3 evaluation/linux_vm.py --kernel /boot/vmlinuz-7.1.5+kali-amd64 --seconds 600
```

WSL2 host, QEMU 11.1.0 TCG, one emulated CPU, 768 MiB memory, Kali `7.1.5+kali-amd64` guest. A cycle runs BusyBox `id`, writes a known file and requests a local HTTP page. The JSON output is collected in guest RAM. Counts include helper processes. The benchmark samples process CPU from `/proc/PID/stat` and peak resident memory from `VmHWM`. It excludes transport, SQLite, the mainframe and CPU time charged to other processes.

| Sensor | Guest time | Cycles | Process | File | Network | Peak RSS | One guest CPU | JSON bytes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| RC1 | 600.65 s | 2,490 | 7,489 | 35,368 | 2,490 | 39,776 KiB | 11.98% | 20,932,996 |
| RC2 | 60.44 s | 285 | 872 | 4,088 | 285 | 39,540 KiB | 10.8% | 2,442,306 |

These are single runs under software emulation. Measure physical endpoint overhead and kernel losses separately before capacity planning.

## Detection and ingestion

```bash
python3 deploy/test-packages.py --benchmark-seconds 300
```

The package suite creates temporary identities and isolated NATS, ClickHouse and OPA containers and runs the native workers. The benchmark submits sequential 32-event batches with exactly one known process marker per batch. It waits for that marker to appear, then checks total storage and the set of alert event IDs. The first 122 setup events are excluded. The current suite also tests assistant TLS with a deterministic local model fixture.

In a WSL2 run using the RC1 mainframe, 951 batches in 300.1 seconds yielded **30,432 events and 951 expected marker IDs**. The observed alert IDs matched the expected set. Mean submission rate was 101.4 events/s, including the wait for each detection. The benchmark polls every 250 ms, so visibility timings include that delay. It does not measure saturation throughput.

| Elapsed from batch submission | p50 | p95 | p99 |
|---|---:|---:|---:|
| Acknowledgment | 34.5 ms | 63.7 ms | 104.4 ms |
| Alert visible via the API | 307.2 ms | 366.4 ms | 444.2 ms |

The [UEBA example](../datasets/ueba/README.md) with five baseline events and two labeled cases yielded one true positive and one true negative at threshold 65. The example validates scoring behavior. Neither dataset supports a claim about real-world precision, recall, or false positives.

## Installed service checks

The [endpoint workflow](../.github/workflows/endpoint.yml) uses disposable GitHub-hosted Windows and Ubuntu runners. It verifies the released archive for the checked-out version, creates a one-day test CA, starts a loopback TLS receiver, installs the service, checks an authenticated heartbeat and three benign workload categories, then stops the service. Upgrade jobs install the signed RC2 package, require its heartbeat, use its installed updater, check the new pin and reject a downgrade before testing current-version telemetry. No event bodies are uploaded. This test requires access to the relevant kernel providers and does not exercise the optional Windows driver. The [driver notes](../agent/sensors-windows/driver/README.md) list its separate release gates.

The [RC2 acceptance run](https://github.com/coldman07/SentinelForge/actions/runs/50579027847) recorded process starts, marker writes, synchronous TCP connections and heartbeats on Windows Server 2022 and Ubuntu 24.04 (`7.0.0-1020-azure`). An [earlier Ubuntu run](https://github.com/coldman07/SentinelForge/actions/runs/50578002582) on `7.0.0-1018-aws` received file events but missed the specific marker. Treat kernel coverage as environment-specific and verify the marker on deployment targets. The Linux tracepoint reports synchronous connections only; a Python socket timeout can cause `connect` to return `EINPROGRESS`.
