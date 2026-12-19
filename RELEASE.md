# SentinelForge v0.1.0-rc.1

This release candidate is for evaluation on dedicated test systems. Each x86-64 package includes its installer, license and deployment guide.

| Asset | Target | Role |
|---|---|---|
| `sentinelforge-mainframe-linux-x86_64.tar.gz` | Linux, systemd 252+, Python 3.14 with venv, glibc 2.34+ | Embedded analyst dashboard, gateway, event store, Sigma, UEBA, correlation and optional assistant |
| `sentinelforge-agent-windows-x86_64.zip` | Windows x64, administrator | Windows service using kernel ETW and the Security event log |
| `sentinelforge-agent-linux-x86_64.tar.gz` | Linux x86-64, systemd, glibc 2.38+, compatible 5.8+ kernel and tracefs | eBPF syscall tracepoints |

**Start with the [deployment guide](https://github.com/coldman07/SentinelForge/blob/v0.1.0-rc.1/deploy/README.md).** Verify the Ed25519 signature in `SHA256SUMS.json` over `SHA256SUMS` with a trusted copy of [deploy/release.pub](https://github.com/coldman07/SentinelForge/blob/v0.1.0-rc.1/deploy/release.pub), then check the package digest. The Windows executable has no Authenticode signature.

The mainframe requires separately provisioned NATS JetStream and ClickHouse. The archive includes TLS configurations and offline certificate helpers. OPA gates response approvals when enabled. The analyst console is loopback-only; restrict local access and use SSH forwarding. Agent traffic uses a separate mutual TLS port. Docker is optional for development.

## Validation and limits

- The package integration test runs native Linux binaries against isolated NATS, ClickHouse and OPA containers. It checks host identity, certificate rejection, audit verification, heartbeat storage and 122 synthetic events, including two detections grouped into one incident. Run `python3 deploy/test-packages.py` after building both Linux archives for local timings.
- In one WSL2 loopback run, the two detections appeared after 294 ms. Two subsequent 60-event batches received acknowledgments in 179 ms and appeared in the overview after 448 ms, measured from the first batch submission. These timings include API polling and exclude kernel capture. Sustained throughput and fleet latency remain unmeasured.
- Both agents support `--check` without attaching kernel sessions. Privileged Windows and Linux service installation, sustained sensor performance and live tracepoint coverage still need validation on target machines.
- Windows collection uses built-in kernel providers. This candidate has no custom kernel driver, tamper prevention, autonomous response executor or automatic upgrade rollback. The bundled rules are a starter set. Review evidence retention, endpoint overhead and alert quality before broader rollout.
