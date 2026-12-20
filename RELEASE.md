# SentinelForge v0.1.0-rc.3

This release candidate is for evaluation on dedicated test systems. Each x86-64 package includes its installer, license and deployment guide.

| Asset | Target | Role |
|---|---|---|
| `sentinelforge-mainframe-linux-x86_64.tar.gz` | Linux, systemd 252+, Python 3.14 with venv, glibc 2.34+ | Embedded analyst dashboard, gateway, event store, Sigma, UEBA, correlation and optional assistant |
| `sentinelforge-agent-windows-x86_64.zip` | Windows x64, administrator | Windows service using kernel ETW and the Security event log |
| `sentinelforge-agent-linux-x86_64.tar.gz` | Linux x86-64, systemd, glibc 2.38+, compatible 5.8+ kernel and tracefs | eBPF syscall tracepoints |

**Start with the [deployment guide](https://github.com/coldman07/SentinelForge/blob/v0.1.0-rc.3/deploy/README.md).** Verify the Ed25519 signature in `SHA256SUMS.json` over `SHA256SUMS` with a trusted copy of [deploy/release.pub](https://github.com/coldman07/SentinelForge/blob/v0.1.0-rc.3/deploy/release.pub), then check the package digest. The Windows executable has no Authenticode signature.

The mainframe requires separately provisioned NATS JetStream and ClickHouse. The archive includes TLS configurations and offline certificate helpers. OPA gates response approvals when enabled. The analyst console is loopback-only; restrict local access and use SSH forwarding. Agent traffic uses a separate mutual TLS port. Docker is optional for development.

## Changes since RC2

- The [default Sigma pack](https://github.com/coldman07/SentinelForge/blob/v0.1.0-rc.3/rules/README.md) now includes seven Linux detections, seven Windows detections and two informational checks. Native mainframe installations and Compose load all 16 on startup.
- ClickHouse now keeps both Sigma and UEBA detections for the same event. Back up an existing database before upgrading. Start the RC3 event store before the gateway to extend the alert sorting key. This cannot recover detections already lost to earlier merges.
- In the Compose dashboard, use **Overview → Test Sigma rules → Send 16 test events**. This opt-in demo submits synthetic records through the normal pipeline, checks each rule ID and opens a filtered view. It can trigger configured integrations. The native console keeps synthetic ingestion disabled.
- To check an enrolled endpoint, save a new text file named `sentinelforge-test.txt` with a line of text in a temporary folder. Check **Detections** for its path and host.
- The Linux agent preserves captured absolute paths during descriptor reuse. The Windows agent accepts both quoting styles in Security log XML. RC2 endpoints can use `sf-update` to install this agent release. Mainframe rules are deployed separately.

## Deployment and upgrade notes

- New agents include `sf-update`, a protected version and digest pin, a startup check and periodic integrity monitoring. The updater verifies the staged package again, refuses downgrades and automatically restores the previous agent after failed service readiness.
- The native assistant, evidence API and model endpoint now use separate TLS 1.3 client and server identities. Use the updated certificate helper and a compatible model endpoint. RC1 installations require a fresh deployment to adopt the new layout.
- The optional kernel image provider builds with the Windows Driver Kit. Its INF passed InfVerif and the package passed Inf2Cat's signability test. The unsigned driver is excluded from all downloads. Windows collection uses built-in kernel ETW.

## Validation and limits

- The package integration test runs native Linux binaries against isolated NATS, ClickHouse and OPA containers. It checks host identity, certificate rejection, audit verification, heartbeat storage and 122 synthetic events, including two detections grouped into one incident. It then verifies the 16 bundled rule matches. Run `python3 deploy/test-packages.py` after building both Linux archives for local timings.
- The Linux agent captured process, file and network activity on a live kernel in a diskless VM. See the [benchmarks](https://github.com/coldman07/SentinelForge/blob/v0.1.0-rc.3/evaluation/README.md) for the test setup, measured results and kernel-specific limits.
- Service update tests exercise signed archives, failed startup, rollback, interrupted transactions and tampered data using simulated service managers. Check the [native acceptance runs](https://github.com/coldman07/SentinelForge/actions/workflows/endpoint.yml) before evaluation on your OS.
- Operating-system administrators retain control over the sensor. Driver signing, broad OS qualification and fleet-scale trials remain open. Response requests are audited only. The bundled rules are a starter set.
