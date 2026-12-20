# SentinelForge deployment

Install the **mainframe** once on a dedicated Linux server. Install an **agent** on each monitored endpoint. Neither package needs Docker at runtime. Keep the agent off the mainframe: collecting the server's own database and log writes can create a feedback loop.

| Package in `release/` | Contents | Network |
|---|---|---|
| `sentinelforge-mainframe-linux-x86_64.tar.gz` | Go gateway with embedded dashboard, event store, Sigma detector and rules, Python UEBA and correlation workers, optional assistant, Rego policy, systemd units | Agent ingress `8443/tcp`; local console `127.0.0.1:8080` |
| `sentinelforge-agent-windows-x86_64.zip` | Windows service, kernel ETW process/file/network collection, Security log 4624/4625 subscription | Outbound HTTPS to mainframe |
| `sentinelforge-agent-linux-x86_64.tar.gz` | Linux service, embedded eBPF syscall tracepoints for process, file and connect activity | Outbound HTTPS to mainframe |

The agent port accepts JSON over TLS 1.3 with per-host certificates: `POST /v1/events`, `POST /v1/events/batch`, `POST /v1/heartbeat` and an identity-checked `GET /healthz`. The console cannot ingest events in this configuration. The local API assumes a trusted single-user server: anyone with loopback access can read evidence. Restrict host logins and SSH forwarding accordingly.

## Download and verify a release

Use the [GitHub release assets](https://github.com/coldman07/SentinelForge/releases) or build from source. This release candidate targets **x86-64**: Windows 10/11 or Linux with glibc 2.38+ for the agent, and **Python 3.14**, glibc 2.34+ and systemd 252+ for the mainframe. Rebuild on the target distribution for other Python versions. The archives contain no pre-enrolled identities. Review these instructions before starting a privileged installer.

From a trusted checkout, pin `deploy/release.pub` independently of the release downloads. The SHA-256 of the public key file for this candidate (including its LF terminator) is `62ce771060566b27a79932937ebe1c0884b17b7480410c00a94433429499731f`. In `gateway/` use the following to stage one verified package in a new directory. Select `mainframe`, `windows-agent`, or `linux-agent` as needed:

```sh
go run ./cmd/update-verify fetch v0.1.0-rc.3 mainframe ../deploy/release.pub ./staged
```

The command verifies the Ed25519 signature on `SHA256SUMS`, the requested tag, filename and digest before writing the archive and both verification files. For offline verification download the archive, `SHA256SUMS` and `SHA256SUMS.json` into the same directory. Verify the checksum file with `go run ./cmd/update-verify verify SHA256SUMS ../deploy/release.pub SHA256SUMS.json` from `gateway/`, check the printed version, then compare `sha256sum <archive>` or `Get-FileHash <archive> -Algorithm SHA256` with the signed entry. Choose an approved tag explicitly. `fetch` only stages files; `apply` checks the installed version before upgrading an endpoint.

## 1. Build the packages independently

From the repository root, run the command for each deployment target. Package scripts write only to build directories and `release/`. They never enroll the build machine. Build on the oldest supported target distribution or use a matching build VM; Rust executables depend on the build host's glibc. Python wheels require the **same Python major/minor** as the server. Check `python-version` inside the mainframe archive. The output directory is ignored by Git.

```bash
# Mainframe: Linux x86-64, Go 1.24+, Rust 1.89+, Python 3.11+ with pip.
# The Go build embeds the checked-in dashboard. After UI changes rebuild it
# with Node 22.12+ and npm (this step also works on Windows).
npm --prefix dashboard-ui ci
npm --prefix dashboard-ui run build
bash deploy/mainframe/package.sh

# Linux agent: x86-64, Go 1.22+, compiler/linker and the Aya toolchain.
rustup toolchain install nightly --component rust-src
cargo install bpf-linker --locked
bash deploy/agent/linux/package.sh
```

```powershell
# Windows agent: Go 1.22+, x64 Rust MSVC, Visual Studio C++ Build Tools and Windows SDK.
.\deploy\agent\windows\package.ps1
```

For repeatable validation on a Linux build host, `python3 deploy/test-packages.py` runs the two Linux packages without installing services. It uses temporary certificates, isolated Docker NATS, ClickHouse and OPA containers with random loopback ports, the agent's `--check`, and synthetic telemetry. It checks host binding, missing credentials, listener isolation, policy decisions, duplicate delivery, heartbeat storage, rules, correlation, pagination and totals. It reports loopback timings. It does not attach kernel probes. Docker is only used by this test and the development Compose stack.

For maintainers: build Windows releases with a clean `CARGO_HOME` outside personal profile directories, since native C dependencies can embed compiler paths. After testing all three packages and reviewing the archive contents, run `python3 deploy/sign-release.py <tag> /secure/path/to/release.key` on the signing machine. This checks the archive structure, writes both checksum files and verifies the signature with `deploy/release.pub`. Publish the three archives and the two checksum files. Use separate keys for release signing and service enrollment.

## 2. Issue separate identities

Prefer managed PKI for a fleet. Use PEM files, a server certificate with a DNS/IP SAN matching the gateway URL and `serverAuth`, and an individual `clientAuth` certificate with URI SAN `urn:sentinelforge:host:<exact-host-id>` for each endpoint. Linux uses the trimmed `/etc/machine-id` (fallback `/etc/hostname`); Windows uses `$env:COMPUTERNAME` with its original case. Ensure IDs are unique, including on cloned VMs. The private keys must be readable unattended by the installed services.

For a small pilot, run these commands on a trusted provisioning machine with OpenSSL 3 and a protected local filesystem. Replace the example name and ID. Keep this directory outside the checkout and container build contexts. When using the extracted mainframe archive, run `bash ./issue-identity.sh` and `bash ./issue-backend.sh` in place of the source-tree paths.

```bash
umask 077
pki="$HOME/sentinelforge-pki"
mkdir -m 700 "$pki"
bash deploy/issue-identity.sh init "$pki/issuer"
bash deploy/issue-identity.sh server "$pki/issuer" sf.example.org "$pki/mainframe"
bash deploy/issue-identity.sh agent "$pki/issuer" WORKSTATION01 "$pki/WORKSTATION01"
bash deploy/mainframe/issue-backend.sh "$pki/backend"
```

Run `issue-backend.sh` once for the mainframe. Repeat the `issue-identity.sh agent` command for each endpoint with its own host ID and a fresh output directory. Transfer only the matching directory over a secure channel:

- Mainframe: `server.key`, `server.crt`, `ca.crt` (trusted agent CA).
- Each agent: `agent.key`, `agent.crt`, `ca.crt` (trusted server CA).
- Backend: `backend/clients/` goes to the mainframe installer. It contains all per-role credentials including the assistant and evidence listener keys. Each of `backend/servers/{nats,clickhouse,opa,model}` goes only to that server's service account. The six links use separate CAs. The five JetStream clients have distinct certificates. Gateway and event store have separate ClickHouse certificates. Only the gateway has an OPA identity.
- Keep `issuer/ca.key` and `backend/issuers/` offline. The helper issues 90-day leaf certificates. Renew before expiry using new output directories and the same issuers. For example, use `bash deploy/issue-identity.sh client "$pki/backend/issuers/nats" detection "$pki/renewed-detection"`. Replace installed files with the original owners/permissions and restart the corresponding services. There is no automatic enrollment, renewal or revocation service. Treat a lost key as an incident.

## 3. Install the mainframe

Use a dedicated x86-64 Linux system with systemd 252+, Bash, curl, OpenSSL 3, `python3` and its `venv` module. Install NATS Server with JetStream and ClickHouse Server as separate native services. The test suite uses NATS 2.14 and ClickHouse 26.8. Bind both to loopback. Restrict TCP 8443 to endpoint networks at the firewall. Do not publish 8080, 4222, 8181, 8444 or the database's native port. The supplied profiles assume a fresh, single-node installation. Do not apply them to a shared or replicated database.

Provision a dedicated ClickHouse account with a strong password. It needs database and table creation, schema alteration, inserts and reads on `sentinelforge`. Example for a ClickHouse administrator, replacing the password before use:

```sql
CREATE USER sentinelforge IDENTIFIED WITH sha256_password BY '<private random password>' HOST LOCAL;
GRANT CREATE DATABASE, CREATE TABLE, ALTER, SELECT, INSERT ON sentinelforge.* TO sentinelforge;
```

Extract the **mainframe** archive into its own directory. Configure the dependencies **before** running `install.sh`:

1. Run NATS with the included `nats.conf` (`nats-server -c /path/to/nats.conf`). Its service user needs write access to `/var/lib/nats/jetstream` and read access to its three identity files in `/etc/nats/tls/`. Size the JetStream storage limit for the workload. Set per-stream retention before the disk quota is reached. The sample authenticates clients with certificates; all workers share one NATS account with access to its subjects. Keep this broker dedicated to SentinelForge.
2. Following account provisioning, put the ClickHouse identity in `/etc/clickhouse-server/tls/` and copy `clickhouse.xml` to `/etc/clickhouse-server/config.d/sentinelforge.xml`. This enables mandatory mTLS on 8444 and disables the default plaintext database ports. Keep private keys readable only by the corresponding service account. Restart both services. Use a TLS client for subsequent database administration.
3. Copy `database.env.example` to a restricted file, set the password privately, then run the installer. It checks for the expected Python version, validates client certificates, checks the database TLS endpoint, and refuses to overwrite an existing installation.

```bash
install -m 600 database.env.example database.env
# Edit database.env privately before continuing.
sudo bash install.sh /secure/mainframe ./database.env /secure/backend/clients
systemctl status sentinelforge.target 'sentinelforge@*.service'
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS http://127.0.0.1:8080/v1/overview
```

The installer places programs in `/opt/sentinelforge`, credentials in `/etc/sentinelforge` and service state in `/var/lib/sentinelforge-<role>`. It installs Python dependencies from bundled wheels. Each process uses its own dynamic systemd user. Only the gateway receives the server key. The gateway and event store share `database.env`. Additional per-role settings go in root-owned mode `0600` files `/etc/sentinelforge/{gateway,event-store,detection,ueba,correlation,assistant}.env`. Restart the affected unit after editing. `SF_AGENT_ADDR` activates mandatory mTLS for agents independently of the internal NATS TLS switch. Keep `SF_TRUST_LOOPBACK_HOST_HEADER` unset here.

Open `http://127.0.0.1:8080/` on the mainframe, or use an authorized tunnel from an analyst workstation:

```bash
ssh -N -L 127.0.0.1:18080:127.0.0.1:8080 analyst@sf.example.org
# Browser: http://127.0.0.1:18080/
```

`/healthz` checks the gateway process. `/readyz` also checks the JetStream event-store consumer registration and access to the four ClickHouse tables. Verify each worker independently: registration persists while a worker is down.

The read-only assistant is optional. Native services require mutual TLS 1.3 on all three assistant links: gateway to assistant (`127.0.0.1:8090`), assistant to the gateway's read-only evidence API (`127.0.0.1:8445`), and assistant to a local OpenAI-compatible model (`https://127.0.0.1:11434/v1/chat/completions`). Configure the model server or a dedicated TLS terminator with `backend/servers/model` and require client certificates from its CA. Set `SF_ASSISTANT_MODEL_URL` and `SF_ASSISTANT_MODEL` in `assistant.env` as needed, then `sudo systemctl enable --now sentinelforge@assistant.service`. Keep all three listeners local. The bundled lab Compose profile still uses HTTP. See [assistant settings](../assistant/README.md).

Control writes are disabled by default. Policy approvals need a separately managed OPA instance. Place the OPA identity in `/etc/opa/tls/` and use the following command under a dedicated account. `opa-authz.rego` restricts the gateway certificate subject to the decision endpoint. Response requests are audited only. See [control-plane configuration](../gateway/README.md).

```sh
opa run --server --addr=127.0.0.1:8181 --authentication=tls --authorization=basic \
  --min-tls-version=1.3 --tls-cert-file=/etc/opa/tls/server.crt \
  --tls-private-key-file=/etc/opa/tls/server.key --tls-ca-cert-file=/etc/opa/tls/ca.crt \
  /opt/sentinelforge/response.rego /opt/sentinelforge/opa-authz.rego
```

## 4. Install endpoint agents

Extract only the relevant **agent** archive on each endpoint. No database, NATS, dashboard token or mainframe private key is required there. Both installers verify the gateway and certificate-to-host match before registering a service. The check does not emit telemetry.

**Windows x64**, elevated Windows PowerShell:

```powershell
.\install.ps1 -GatewayUrl 'https://sf.example.org:8443/v1/events' -IdentityDir 'C:\Provisioning\WORKSTATION01'
Get-Service SentinelForgeWindowsSensor
```

The service runs as LocalSystem, stores its executable and identity under `%ProgramFiles%\SentinelForge Agent` with SYSTEM/Administrators access, and uses service-specific SCM environment values. Enable the relevant Windows logon audit policies for Security events. Kernel ETW uses Windows' built-in providers; no custom driver or blocking filter is installed.

**Linux x86-64** with systemd, Linux 5.8+ with eBPF ring buffers and mounted tracefs. Verify the [tracepoint layouts and coverage](../agent/sensors-linux/README.md) for the target kernel. Lockdown, unsupported layouts or restricted capabilities can prevent attachment.

```bash
sudo bash install.sh https://sf.example.org:8443/v1/events /secure/endpoint-identity
systemctl status sentinelforge-agent
sudo journalctl -u sentinelforge-agent -n 40
```

The service reads `/etc/sentinelforge-agent/` and runs `/usr/local/sbin/sentinelforge-agent` with a restricted capability set for BPF, performance events and process metadata. Remove protected staging copies after verifying installation according to your credential handling policy.

## 5. Acceptance and operation

1. On a monitored host, start a benign process such as `whoami.exe` or `/usr/bin/id`.
2. In **Event stream**, select **Process** and search the host ID. Check the new timestamp, provider and executable. **Endpoints** shows the last event separately from authenticated 30-second check-ins. Check-ins older than two minutes are overdue. Open a row for queue depth and delivery counters. Check-ins expire after 30 days. A heartbeat confirms communication; it cannot attest to complete kernel capture.
3. Inspect `journalctl -u sentinelforge@gateway -u sentinelforge@event-store` for transport/storage errors. The sensor buffers 4,096 events in memory before writing to a private SQLite outbox (`/var/lib/sentinelforge-agent/outbox.db` or the Windows service directory). The outbox retains up to 200,000 events or 128 MiB of JSON, plus SQLite overhead. Protect this sensitive data with disk encryption. Unconfirmed submissions retry with exponential backoff capped at 30 seconds. Full queues, disk errors, malformed events and crashes before commit can cause loss. The drop counter covers delivery losses since process start; kernel ring losses are outside its scope. JetStream deduplicates host/event pairs within its duplicate window. Plan retention and monitor disk capacity on both stores.
4. The mainframe loads 14 security rules and two informational checks. On a monitored endpoint, write a line to a new `sentinelforge-test.txt` in a temporary directory. Search **Detections** for that filename and check the endpoint identity. Delete your test file after verification. The [catalog](https://github.com/coldman07/SentinelForge/blob/v0.1.0-rc.3/rules/README.md) covers each rule and its dependencies. The optional Windows kernel provider is required for live driver events.
5. Tune the bundled example rules and UEBA baseline before using alerts for operational decisions. Seed UEBA with trusted data if available. The default warm-up learns incoming activity. Incident correlation keeps a bounded in-memory history.

For an existing RC2 mainframe using the default rule directory, verify and extract the RC3 mainframe archive in a separate staging directory. Review the YAML files under `rules/`. Back up the current rules and install only new, approved files, owned by root and readable by the detection service. Keep local overrides separate and avoid duplicate IDs. Restart `sentinelforge@detection` and confirm the loaded count in its journal. Sensor upgrades are independent.

The RC2 detector can read these rules, but its event store can replace one engine's detection with another for the same event. Upgrade the event store alongside the gateway. Back up ClickHouse before upgrading and start the RC3 event store first. It adds `detection_type` to the alert sorting key on startup using the `ALTER` permission above. Previously merged detections cannot be reconstructed by this change.

Stop collection with `sudo systemctl disable --now sentinelforge-agent` or `Stop-Service SentinelForgeWindowsSensor` followed by `Set-Service SentinelForgeWindowsSensor -StartupType Disabled`. Stop the mainframe with `sudo systemctl disable --now sentinelforge.target`; separately disable the optional assistant if enabled. The installers refuse to overwrite existing installations. Retain a versioned copy of the previous binaries, identity and configuration before a manual upgrade or rollback. Service removal and evidence deletion are separate administrative operations.

## 6. Signed endpoint upgrades

New installations from `v0.1.0-rc.2` include `sf-update`, `release.pub` and `agent.json`. The installer protects the key and version/digest pin with the same permissions as the endpoint identity. On Linux the configuration lives under `/etc/sentinelforge-agent`; on Windows it lives under `%ProgramFiles%\SentinelForge Agent`. Linux verifies the executable before service launch. Both agents verify their pin at startup, repeat the check every minute, and flag degradation on a later mismatch. Administrators retain control of the service and its trust files. These controls assume a trusted OS and administrators.

Use `fetch` on a trusted staging host for the desired **newer** agent tag. Transfer the resulting three files together to a protected directory on the endpoint. Start with a canary group. With the service healthy and running, apply the staged release using the **installed** updater. Set `TAG` to the approved version and `STAGED` to the directory:

```bash
sudo /usr/local/sbin/sf-update check-installed
sudo /usr/local/sbin/sf-update apply "$TAG" "$STAGED"
```

```powershell
$tool = "$env:ProgramFiles\SentinelForge Agent\sf-update.exe"
& $tool check-installed
& $tool apply $env:TAG $env:STAGED
```

`apply` checks the current executable and only accepts a strictly higher semantic version, including numeric release candidate ordering. It verifies the staged metadata against the installed key and reads only the platform sensor from the verified archive. It records a recovery copy, stops the service, replaces the executable and pin, and starts the service. Within 30 seconds the new version must report kernel readiness with the matching service PID for five consecutive seconds. Otherwise the updater restores the previous binary and pin, restarts it, and exits with an error. If interrupted, use the installed `sf-update recover` as administrator and check the service and dashboard. Recovery requires the pending transaction and matching previous digest. A completed rollout cannot be downgraded using `apply`.

Check the first new heartbeat, queue depth, drop count and test events before deploying to more hosts. A local readiness marker does not prove delivery. A host may miss events during a restart. Roll out changes to the updater, service configuration, drivers and mainframe separately under change control. For signing-key rotation distribute the next public key independently to each protected `release.pub`, allow both keys on separate lines during migration, then remove the retired key. No downloaded file can replace the installed trust list.

**RC1 migration:** the first candidate predates these pins and the additional backend identities. Use a fresh installation with newly provisioned service credentials for this pilot. Preserve the old configuration and evidence and drain endpoint queues before retiring any RC1 service.
