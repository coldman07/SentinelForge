<div align="center">

# 🛡️ SentinelForge

### Agentic AI-driven Endpoint Detection & Response (EDR) for Windows and Linux

*Kernel-level telemetry · Hybrid detection (Sigma + UEBA) · Attack-chain correlation · Evidence-grounded AI analyst · Human-approved adaptive rules*

![Status](https://img.shields.io/badge/status-release%20candidate-orange)
![License](https://img.shields.io/badge/license-Apache%202.0-blue)
![Platforms](https://img.shields.io/badge/endpoints-Windows%20%7C%20Linux-informational)
![Rust](https://img.shields.io/badge/agent-Rust-dea584?logo=rust&logoColor=white)
![Go](https://img.shields.io/badge/backend-Go-00ADD8?logo=go&logoColor=white)
![Python](https://img.shields.io/badge/ML%20%26%20AI-Python-3776AB?logo=python&logoColor=white)
![React](https://img.shields.io/badge/dashboard-React-3178C6?logo=react&logoColor=white)

</div>

---

> **[Download the release candidate](https://github.com/coldman07/SentinelForge/releases/tag/v0.1.0-rc.2)** · [Install and verify](deploy/README.md) · [Release notes](RELEASE.md) · [Benchmarks](evaluation/README.md)
>
> Install one Linux mainframe and a separate Windows ETW or Linux eBPF agent on each endpoint. Docker Compose remains the local test stack. The architecture below includes longer-term design goals; the deployment guide describes the current runtime.

> ⚠️ **Authorised use only.** Deploy agents only on systems you own or have explicit written permission to monitor, and run all attack simulations in an isolated lab.

## 📑 Table of Contents

1. [Overview](#-overview)
2. [Why SentinelForge](#-why-sentinelforge)
3. [Key Features](#-key-features)
4. [Architecture](#-architecture)
5. [Component Deep Dive](#-component-deep-dive)
6. [Event Schema](#-event-schema)
7. [Detection Pipeline](#-detection-pipeline)
8. [Agentic AI Assistant](#-agentic-ai-assistant)
9. [Adaptive Rule Lifecycle](#-adaptive-rule-lifecycle)
10. [Policy-Controlled Response](#-policy-controlled-response)
11. [Tech Stack](#-tech-stack)
12. [Reused Open-Source Components](#-reused-open-source-components)
13. [Repository Structure](#-repository-structure)
14. [Getting Started](#-getting-started)
15. [Configuration](#-configuration)
16. [Evaluation & Benchmarking](#-evaluation--benchmarking)
17. [Security Model](#-security-model-of-the-edr-itself)
18. [Roadmap](#-roadmap)
19. [Contributing](#-contributing)
20. [License & Disclaimer](#-license--disclaimer)

---

## 🔎 Overview

**SentinelForge** is an open-source EDR platform that monitors **Windows and Linux** endpoints through one unified pipeline.

A lightweight native agent collects process, authentication, file, service, persistence and network telemetry. A gateway validates and normalises events into a common schema and streams them to a detection engine that combines **Sigma and native rules** with **User and Entity Behaviour Analytics (UEBA)**. Alerts are enriched with threat-intelligence and vulnerability context, then **correlated into attack-chain incident timelines**.

An **agentic AI assistant** helps analysts retrieve evidence, explain alerts and draft investigation summaries, using read-only tools and citing the underlying events. A **human-approved adaptive rule workflow** turns validated novel behaviour into candidate detections that must pass validation, replay testing and review before they are ever deployed.

The design deliberately favours **explainability, auditability and controlled response** over unrestricted autonomous action.

## 💡 Why SentinelForge

| Problem | Approach |
|---|---|
| Static rules miss novel behaviour | UEBA anomaly scoring alongside Sigma and native rules |
| Anomaly alerts arrive without context | Threat-intel enrichment and attack-chain timelines |
| Analysts spend hours stitching evidence together | AI assistant that retrieves evidence and cites event IDs |
| Auto-generated detections are risky | Validate → replay-test → review → approve → version → roll back |
| Autonomous response can cause damage | RBAC, policy-as-code approval gates, tamper-evident audit log |
| Agent updates can interrupt collection | Signed, staged endpoint updates with automatic rollback after failed startup |

## ✨ Key Features

- **Native cross-platform agent** — Rust agent using eBPF on Linux and ETW (plus an optional kernel driver) on Windows.
- **Hybrid detection** — Sigma rules, native rules, UEBA anomaly scores and threat-intel context.
- **Attack-chain correlation** — evidence-linked incident timelines mapped to MITRE ATT&CK.
- **Agentic AI analyst** — natural-language investigation with citations and read-only tools.
- **Adaptive rule lifecycle** — generate, validate, replay-test, approve, version and roll back detections.
- **Policy-controlled response** — role permissions and approval gates enforced as code (OPA).
- **Endpoint protection** — mutual TLS, signed agent updates, local integrity checks, restricted service permissions and a hash-chained audit log.
- **Measurable** — built-in benchmarking for precision, recall, FPR, latency and agent overhead.

## 🏗️ Architecture

### System overview

```
┌──────────────────────────────────────────────────────────────────────────────────┐
│                                  ENDPOINTS                                       │
│                                                                                  │
│   ┌──────────────────────────────┐        ┌──────────────────────────────┐       │
│   │        Windows Agent         │        │         Linux Agent          │       │
│   │  Rust core                   │        │  Rust core                   │       │
│   │  • ETW providers             │        │  • eBPF sensors (aya)        │       │
│   │  • Kernel driver (optional)  │        │  • auditd / fanotify fallback│       │
│   │  • Self-protection           │        │  • Self-protection           │       │
│   │  • Local queue + governor    │        │  • Local queue + governor    │       │
│   └──────────────┬───────────────┘        └──────────────┬───────────────┘       │
└──────────────────┼───────────────────────────────────────┼───────────────────────┘
                   │         gRPC + Protobuf over mTLS     │
                   ▼                                       ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│                          INGESTION GATEWAY  (Go)                                 │
│    Agent auth · schema validation · normalisation · rate limiting · enrolment    │
└───────────────────────────────────────┬──────────────────────────────────────────┘
                                        ▼
                       ┌───────────────────────────────┐
                       │   EVENT BUS (NATS / Kafka)    │
                       └───┬───────────┬───────────┬───┘
                           ▼           ▼           ▼
              ┌─────────────────┐ ┌──────────┐ ┌────────────────┐
              │ DETECTION ENGINE│ │ EVENT    │ │ UEBA SERVICE   │
              │ (Rust)          │ │ STORE    │ │ (Python)       │
              │ Sigma + native  │ │ ClickHouse│ │ baselines,     │
              │ rules, sequences│ │ / Open-  │ │ anomaly scores,│
              │                 │ │ Search   │ │ explanations   │
              └────────┬────────┘ └────┬─────┘ └───────┬────────┘
                       └───────────────┼───────────────┘
                                       ▼
                     ┌───────────────────────────────────┐
                     │  ENRICHMENT & ALERT SCORING       │
                     │  threat intel · KEV/EPSS · ATT&CK │
                     └─────────────────┬─────────────────┘
                                       ▼
                     ┌───────────────────────────────────┐
                     │  ATTACK-CHAIN CORRELATION         │──► Incident timelines
                     └─────────────────┬─────────────────┘
                                       │
          ┌────────────────────────────┼─────────────────────────────┐
          ▼                            ▼                             ▼
┌───────────────────┐      ┌─────────────────────┐       ┌────────────────────────┐
│ ANALYST DASHBOARD │◄────►│ AI ASSISTANT        │──────►│ ADAPTIVE RULE WORKFLOW │
│ (React/TypeScript)│      │ (Python, read-only  │       │ validate → replay →    │
│                   │      │  tools, guardrails) │       │ approve → version      │
└─────────┬─────────┘      └─────────────────────┘       └────────────────────────┘
          ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│     CONTROL PLANE (Go) + POLICY ENGINE (OPA)                                     │
│     RBAC · approval gates · response orchestration · signed agent updates        │
│     PostgreSQL: rules, users, incidents, policies, hash-chained audit log        │
└──────────────────────────────────────────────────────────────────────────────────┘
```

### Data flow

```mermaid
flowchart LR
    A[Rust agents<br/>eBPF / ETW] -->|gRPC + mTLS| B[Go ingestion gateway]
    B --> C[(Event bus<br/>NATS / Kafka)]
    C --> D[Detection engine<br/>Sigma + native rules]
    C --> E[(Event store<br/>ClickHouse / OpenSearch)]
    C --> F[UEBA service]
    G[Threat intel, KEV, EPSS] --> H
    D --> H[Alert scoring and enrichment]
    F --> H
    H --> I[Attack-chain correlation]
    I --> J[(Incidents and timelines)]
    J --> K[Analyst dashboard]
    J --> L[AI assistant<br/>read-only tools]
    L --> M[Candidate rule generator]
    M --> N{Human review and approval}
    N -->|approved + versioned| D
    K --> O[Policy engine OPA]
    O -->|approval gate| P[Control plane]
    P -->|signed commands| A
```

## 🧩 Component Deep Dive

### 1. Endpoint agent (Rust)
A privileged telemetry sensor with service recovery and restricted local storage.

**Implemented slices:** the Linux Rust loader and eBPF programs emit process, file and network events in the shared JSON shape, including process identity when `/proc` resolves it. The Windows Rust sensor reads process starts, file create/delete/write events, outbound TCP connects, accepted TCP connections, UDP sends/receives, and successful/failed logons, then POSTs them to the gateway. It includes process context when ETW supplies a PID already observed by the process sensor. It can run in foreground lab mode or as a Windows service. Kernel trace collection requires an elevated service account; file paths may use device names.

| Category | Windows | Linux |
|---|---|---|
| **Process** | ETW `Microsoft-Windows-Kernel-Process` (process start → gateway) | eBPF (`execve`, `exit`, fork lineage) |
| **Authentication** | Security log (4624/4625) via Windows Event Log subscription | journald (sshd, sudo, PAM), auth logs |
| **File** | Kernel File I/O ETW (create/delete/write); minifilter (optional) | eBPF / fanotify on selected paths |
| **Service** | Service install/start events (7045, SCM) | systemd unit events |
| **Persistence** | Run keys, scheduled tasks, services, WMI | cron, systemd units, shell profiles, `authorized_keys` |
| **Network** | Kernel TCP/IP and UDP/IP ETW (TCP connect/accept, UDP send/receive) | eBPF socket tracing (connect/accept/DNS) |

Installed sensors spool events to a bounded SQLite queue, deliver batches over mTLS and report delivery health every 30 seconds. The table includes planned capabilities; see the [Windows](agent/README.md) and [Linux](agent/sensors-linux/README.md) coverage notes.

### 2. Ingestion gateway (Go)
The gateway validates JSON telemetry and publishes accepted events to NATS JetStream. The mainframe deployment checks the client certificate against the event's host ID on a separate ingestion listener. Dashboard and operator APIs stay on loopback. Protobuf/gRPC remains planned.

### 3. Event bus
NATS JetStream decouples ingestion from consumers. ClickHouse consumers read the durable event and alert streams and acknowledge messages after storage. The Rust Sigma worker and Python UEBA worker consume durable event streams and publish evidence-linked matches to the durable alerts stream. Kafka/Redpanda remains an alternative for a later deployment profile.

### 4. Detection engine (Rust)
The Rust worker loads Sigma YAML rules, consumes normalized events from JetStream, and publishes matches to `SENTINELFORGE_ALERTS`. The evaluator supports a documented Sigma subset: selection conditions, common field modifiers, logsource filters and rule metadata. The event-store consumer persists alerts in ClickHouse, and the local dashboard shows their rule, severity, host and event evidence. Native rules, threshold/sequence logic, ATT&CK mappings and hot reload remain planned.

### 5. UEBA service (Python)
The `ml/` package extracts process, file, network, authentication and time features and scores them against explainable per-host, per-user and per-image baselines. It persists trusted baselines, reports offline classification metrics for labeled samples, and has a durable JetStream worker that publishes evidence-linked alerts. File and network process correlation is limited by the current event schema, and the included labeled data is synthetic demo material.

### 6. Enrichment & scoring
The `correlation/` M6 worker consumes detection alerts from JetStream, adds indicator matches from configured JSON feeds, checks CVEs against CISA KEV and FIRST EPSS, resolves ATT&CK tags, and publishes enriched alert records to `SENTINELFORGE_ENRICHED`. Asset criticality can be configured with `SF_ASSET_CRITICALITY_JSON`.

### 7. Attack-chain correlation
The M6 worker maintains a bounded rolling alert window, groups alerts by shared entities and time, and publishes correlated incident snapshots to `SENTINELFORGE_INCIDENTS`. Snapshots include source alert evidence and resolved ATT&CK tactics and techniques. The current correlation links shared entities and time; process-tree progression remains limited by the alert data available to the worker.

### 8. Storage
- **ClickHouse:** event and alert consumers persist searchable event fields and full JSON evidence in `sentinelforge.events` and `sentinelforge.alerts`. Loopback-only APIs supply recent records to the dashboard; broader query and hunting APIs remain planned.
- **OpenSearch:** a possible alternative or complementary search backend for a later deployment profile.
- **PostgreSQL:** rules and versions, users and roles, incidents, policies, approvals, audit log.

### 9. Control plane (Go) and policy engine
The gateway includes a local control-plane API for rule candidates, replay reports, approvals, immutable signed versions, rollback records, response requests, and a hash-chained audit log. Candidate validation and replay use the same Rust Sigma parser/evaluator as detection. **Open Policy Agent (OPA)** makes fail-closed response approval decisions; requests are recorded but are not executed by this stage.

### 10. Analyst dashboard (React + Vite)
The React/Vite dashboard is embedded in the gateway. It shows time-window totals, event and detection activity, endpoint inventory, filtered evidence, incident timelines and JSON export. Alert explanations and incident investigations use the optional read-only assistant.

## 📐 Event Schema

Telemetry is normalised into a unified cross-platform schema, designed to map cleanly to **OCSF** (and ECS). Illustrative example:

```json
{
  "event_id": "b6f1c9e2-3a4d-4c1e-9f0a-7e5d2c1b8a90",
  "timestamp": "2026-01-15T10:42:07.318Z",
  "host": { "host_id": "win-lab-01", "os": "windows", "os_version": "10.0.19045", "agent_version": "0.1.0" },
  "category": "process",
  "action": "create",
  "user": { "name": "labuser", "sid": "S-1-5-21-...", "privilege": "standard" },
  "process": {
    "pid": 4312,
    "name": "powershell.exe",
    "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "command_line": "powershell.exe -enc ...",
    "hash": { "sha256": "..." },
    "parent": { "pid": 2210, "name": "winword.exe" }
  },
  "raw": { "source": "ETW", "provider": "Microsoft-Windows-Kernel-Process" },
  "schema_version": "1.0"
}
```

Categories: `process`, `authentication`, `file`, `service`, `persistence`, `network`. The current transport uses JSON. The proposed Protobuf contract is [`proto/events/v1/event.proto`](proto/events/v1/event.proto).

## 🎯 Detection Pipeline

1. **Collect** — agent sensors emit raw events.
2. **Ingest & normalise** — gateway validates and maps to the shared schema.
3. **Rule matching** — Sigma and native rules evaluate the stream.
4. **UEBA scoring** — behaviour is compared with entity baselines.
5. **Enrichment** — threat-intel, vulnerability and asset context are attached.
6. **Scoring** — severity, anomaly score and context produce a prioritised alert.
7. **Correlation** — alerts are grouped into incidents with ATT&CK-mapped timelines.
8. **Analyst workflow** — triage, investigate with the assistant, decide on response.

## 🤖 Agentic AI Assistant

An **analyst co-pilot, not an autonomous operator.**

**Capabilities**
- Natural-language questions ("What did `host-07` do in the 10 minutes before this alert?").
- Event, alert, entity and incident retrieval through tools.
- Explanations of why an alert fired (rule logic, anomaly features, intel matches).
- Investigation summaries that **cite underlying event IDs**.
- Candidate-rule proposals for human review.

The first M7 slice is available in `assistant/`: a loopback HTTP service that
retrieves bounded recent events and alerts, asks an OpenAI-compatible model to
analyze that evidence, checks cited event IDs, and writes JSONL audit records.
It also retrieves incident evidence and integrates with the dashboard. It has no write or response tools.

**Guardrails**
- **Read-only tools** by default, exposed through a narrow API (MCP-style).
- **Evidence-grounded answers** — claims must reference stored events; unsupported claims are flagged.
- **No direct response actions** — consequential actions go through the policy engine and human approval.
- **Prompt-injection resistant** — telemetry (command lines, file names, log text) is treated as *untrusted data*, never as instructions.
- **Full audit** — prompts, tool calls and outputs are logged.
- **Model flexibility** — works with hosted or local models (e.g., Ollama/vLLM) for privacy-sensitive deployments.

## 🔄 Adaptive Rule Lifecycle

Validated novel behaviour can become a detection, **but is never deployed automatically**.

```
Generate ─► Schema validation ─► Replay test ─► Human review ─► Approve ─► Version & sign ─► Staged deploy
                                 (malicious +      │                                              │
                                  benign data)     └─► Reject / archive              Monitor ─► Rollback
```

| Stage | Purpose |
|---|---|
| **Generate** | Draft a candidate from a validated anomaly or analyst request |
| **Schema validation** | Reject malformed rules, unknown fields, unsafe or overly broad patterns |
| **Replay testing** | Must detect labelled malicious data and stay quiet on benign data |
| **Review** | Analyst inspects logic, test results and expected noise |
| **Approval** | Authorised approver signs off; recorded in the audit log |
| **Versioning** | Immutable, signed versions with diffs and authorship |
| **Rollback** | One-step revert to any prior approved version |

## 🚦 Policy-Controlled Response

Response actions are **gated, role-aware and audited**, with policies expressed as code in OPA.

| Role | Typical permissions |
|---|---|
| **Viewer** | Read alerts, incidents and dashboards |
| **Analyst** | Investigate, annotate, use the assistant, propose rules, request response |
| **Approver / Lead** | Approve rules and response actions |
| **Admin** | Manage users, policies and agent enrolment |

Example actions: tag host, network-isolate host, collect additional artefacts, kill process, disable account. Each requires the policy-defined approval level, a justification and an immutable audit entry.

## 🧰 Tech Stack

| Layer | Technology |
|---|---|
| **Endpoint agent** | Rust |
| **Linux sensors** | eBPF (`aya`, C where required), auditd/fanotify fallback |
| **Windows sensors** | ETW, optional kernel minifilter/driver |
| **Transport** | gRPC + Protobuf over mTLS |
| **Event bus** | NATS JetStream or Kafka/Redpanda |
| **Ingestion & control plane** | Go |
| **Detection engine** | Rust (Sigma + native rules) |
| **UEBA / ML** | Python: scikit-learn, PyOD, River, SHAP |
| **AI assistant** | Python: LangGraph or PydanticAI, MCP tools, Ollama/vLLM |
| **Event storage** | ClickHouse and/or OpenSearch |
| **Metadata storage** | PostgreSQL (+ pgvector for retrieval) |
| **Policy** | Open Policy Agent (OPA) |
| **Dashboard** | TypeScript, React |
| **Observability** | OpenTelemetry, Prometheus, Grafana |
| **Deployment** | Docker Compose (dev), Kubernetes + Helm (prod) |
| **Testing** | cargo test, go test, pytest, Atomic Red Team / Caldera |

## ♻️ Reused Open-Source Components

SentinelForge builds on proven projects instead of reinventing commodity layers. *Verify each project's current license and maintenance status before integrating.*

| Need | Projects |
|---|---|
| Linux eBPF sensing | Tetragon, Falco (libs), Tracee, `aya`, `cilium/ebpf` |
| Windows telemetry | ETW (`ferrisetw`, krabsetw), osquery |
| Detection content | Sigma (SigmaHQ, pySigma), YARA / yara-x, MITRE ATT&CK |
| Schema | OCSF, ECS |
| Pipeline | Vector, OpenTelemetry Collector, NATS, Kafka |
| Storage | ClickHouse, OpenSearch, PostgreSQL, DuckDB |
| Threat intel | abuse.ch, AlienVault OTX, MISP, OpenCTI |
| Vulnerability context | NVD, CISA KEV, EPSS, OSV |
| ML | scikit-learn, PyOD, River, SHAP |
| AI | LangGraph, PydanticAI, Ollama, vLLM, NeMo Guardrails / Llama Guard |
| Policy & integrity | OPA, TUF, Sigstore/cosign, immudb |
| Forensics / SOAR | Velociraptor, Timesketch, Shuffle, DFIR-IRIS |
| Testing | Atomic Red Team, Caldera, OTRF Security-Datasets, EVTX-ATTACK-SAMPLES |

> **License note:** some components (e.g., Wazuh, Velociraptor, MISP, Chainsaw, Hayabusa) are GPL/AGPL. Run them as separate services, or use them as references, rather than linking them into SentinelForge, to keep the core under Apache-2.0.

**What SentinelForge builds itself:** the agent runtime (governor, self-protection, update logic), unified normalisation and correlation engine, the adaptive rule lifecycle, the guardrailed evidence-grounded assistant, and the approval-based response workflow.

## 📁 Repository Structure

> The repository includes the gateway, event store, Linux and Windows sensor slices, Sigma evaluator, and initial UEBA library and worker. Other directories below describe planned components.

```
SentinelForge/
├── agent/
│   ├── core/               # Rust: runtime, queue, governor, transport
│   ├── sensors-linux/      # eBPF programs and loaders
│   ├── sensors-windows/    # ETW consumers; driver/ for the kernel component
│   └── updater/            # signed update client
├── proto/                  # Protobuf: events, enrolment, commands
├── gateway/                # Go: ingestion, JetStream consumer, ClickHouse event store
├── control-plane/          # Go: enrolment, policy, response, updates, RBAC
├── detection/              # Rust: standalone Sigma parser and evaluator (subset)
├── correlation/            # attack-chain builder and timeline service
├── ml/                     # Python: UEBA features and explainable baseline scorer
├── assistant/              # Python: agent, read-only tools, guardrails
├── rulelifecycle/          # generate, validate, replay, approve, version, roll back
├── dashboard-ui/           # React/Vite analyst dashboard; production assets embedded in gateway
├── rules/                  # Sigma and native rule packs
├── policy/                 # OPA/Rego policies
├── datasets/               # labelled attack scenarios and benign baselines
├── evaluation/             # benchmark harness and reports
├── deploy/                 # docker-compose, Helm charts, env templates
├── docs/                   # architecture, ADRs, threat model
└── tests/                  # integration and replay tests
```

## 🚀 Getting Started

The ingestion, storage, dashboard, Sigma detection, and UEBA slices run locally with Docker Compose. This quick start uses the development-only Compose credentials; do not expose these services to an untrusted network.

```bash
git clone https://github.com/coldman07/SentinelForge.git
cd SentinelForge

# Start the local gateway, dashboard, event bus, ClickHouse store, and workers
docker compose -f deploy/docker-compose.yml up -d --build nats clickhouse gateway event-store detection ueba enrichment-correlation
```

Wait for ClickHouse and NATS to become healthy, then open `http://127.0.0.1:8080/`. The gateway dashboard and event API bind to loopback. The first startup builds the Go and Rust images and may take several minutes.

### Send a test event

The included demo Sigma rule matches a process command line containing `sentinelforge-demo-marker`. Post this synthetic event to exercise ingestion, JetStream, detection, ClickHouse storage, and the dashboard. Use a new `event_id` each time you send it.

```sh
curl -i http://127.0.0.1:8080/v1/events \
  -H 'Content-Type: application/json' \
  -d '{"event_id":"8a73b89f-140a-4ff4-883a-3b56e13642ef","timestamp":"2026-11-09T00:00:00Z","host":{"host_id":"demo-linux-01","os":"linux","os_version":"local-demo","agent_version":"0.1.0"},"category":"process","action":"create","user":{"name":"demo-user","privilege":"standard"},"process":{"pid":48123,"name":"demo-process","path":"/usr/bin/demo-process","command_line":"demo-process --sentinelforge-demo-marker"},"raw":{"source":"manual-demo","provider":"quick-start"},"schema_version":"1.0"}'
```

On Windows PowerShell, use `curl.exe` and a here-string for the request body:

```powershell
$event = @'
{"event_id":"8a73b89f-140a-4ff4-883a-3b56e13642ef","timestamp":"2026-11-09T00:00:00Z","host":{"host_id":"demo-linux-01","os":"linux","os_version":"local-demo","agent_version":"0.1.0"},"category":"process","action":"create","user":{"name":"demo-user","privilege":"standard"},"process":{"pid":48123,"name":"demo-process","path":"/usr/bin/demo-process","command_line":"demo-process --sentinelforge-demo-marker"},"raw":{"source":"manual-demo","provider":"quick-start"},"schema_version":"1.0"}
'@
curl.exe -i http://127.0.0.1:8080/v1/events -H "Content-Type: application/json" --data-binary $event
```

In either shell, query the event and alert APIs after a few seconds:

```sh
curl http://127.0.0.1:8080/v1/events
curl http://127.0.0.1:8080/v1/alerts
```

The new event should appear with `host_id` set to `demo-linux-01`, and the matching alert should include the `SentinelForge Demo Marker Process` rule. The same data appears in the dashboard. A `202 Accepted` response means JetStream accepted the event; the event and alert APIs show what has reached ClickHouse.

The detection worker loads `.yml` and `.yaml` rules recursively from `rules/sigma`. Set `SF_RULES_DIR` to use another directory. Matching events are published to the durable `SENTINELFORGE_ALERTS` stream. The Compose setup configures ClickHouse as user `sentinelforge` with the development password `sentinelforge-compose-local-password`; if you override `SF_CLICKHOUSE_PASSWORD`, Compose passes that same value to ClickHouse, the gateway, and the event-store consumer.

### Forward alerts to AiSOC

SentinelForge can forward each **new Sigma alert** to AiSOC's authenticated `POST /v1/ingest/batch` endpoint. AiSOC receives it as a `sentinelforge` connector event, including the matched rule metadata and source event evidence. AiSOC then applies its own normalization, detection, correlation, and triage. This bridge needs an AiSOC ingest token (create one in AiSOC with `make ingest-token`); it does not require a hosted LLM API key. See AiSOC's [ingest API example](https://github.com/beenuar/AiSOC#connect-real-data).

Set these variables in the shell where you run Compose, using AiSOC's actual published ingest URL and a token scoped to the intended tenant:

```powershell
$env:SF_AISOC_INGEST_URL = 'http://host.docker.internal:8081/v1/ingest/batch'
$env:SF_AISOC_INGEST_TOKEN = '<token from AiSOC make ingest-token>'
$env:SF_AISOC_CONNECTOR_ID = 'sentinelforge-prod'
docker compose -f deploy/docker-compose.yml up -d --build event-store
```

For Bash, use `export SF_AISOC_INGEST_URL=...` and `export SF_AISOC_INGEST_TOKEN=...` before the same Compose command. The defaults are connector ID and type `sentinelforge`, which AiSOC treats as a generic source unless you configure a connector profile. SentinelForge maps its levels to AiSOC's `info`, `low`, `medium`, and `high` ladder; the original Sigma level and rule metadata remain in the attached evidence. The durable forwarder starts from alerts created after it is first enabled; existing SentinelForge alerts are not replayed. If AiSOC is unavailable or rejects a request, the forwarder retries the alert and keeps local ClickHouse storage independent. The forwarded event contains endpoint, user, process, and rule evidence, so enable this only when that data is appropriate to send to your AiSOC deployment. On Linux Docker hosts, Compose maps `host.docker.internal` to the host gateway for reaching an AiSOC service published on the host.

The Python UEBA worker starts with the Compose stack. It creates a durable
consumer on `SENTINELFORGE_EVENTS`, stores its baseline in the `ueba-data`
volume, and publishes anomalous events to the same alert stream. Without a
pre-seeded baseline it learns from the stream during the configured warm-up;
for real environments, seed it with a trusted JSONL baseline using
`SF_UEBA_BASELINE_SEED` before startup. The included demo data is synthetic and
only intended to illustrate the offline evaluator.

To stop the local services, run `docker compose -f deploy/docker-compose.yml down`. Add `-v` only if you also want to delete the local event, baseline, and queue data. For separate machines follow the [native deployment guide](deploy/README.md). Do not expose the development Compose ports to other machines.

**Recommended lab setup:** an isolated network with one Linux and one Windows VM as endpoints, plus a host with at least 8 GB RAM for the server stack.

## ⚙️ Configuration

The local gateway, event store, detection worker and UEBA worker read these development settings:

| Variable | Description | Example |
|---|---|---|
| `SF_GATEWAY_ADDR` | Gateway listen address | `:8080` |
| `SF_NATS_URL` | NATS server URL used by gateway and consumer | `nats://127.0.0.1:4222` |
| `SF_CLICKHOUSE_URL` | ClickHouse HTTP endpoint | `http://127.0.0.1:8123` |
| `SF_CLICKHOUSE_USER` | ClickHouse username used by Compose services | `sentinelforge` |
| `SF_CLICKHOUSE_PASSWORD` | ClickHouse password shared by Compose services; development fallback only | `sentinelforge-compose-local-password` |
| `SF_CLICKHOUSE_CA_FILE` / `SF_OPA_CA_FILE` | PEM trust roots for HTTPS ClickHouse and OPA endpoints | *(unset)* |
| `SF_CLICKHOUSE_CERT_FILE` / `SF_CLICKHOUSE_KEY_FILE`, `SF_OPA_CERT_FILE` / `SF_OPA_KEY_FILE` | Optional client identity pairs for mutual TLS to ClickHouse or OPA | *(unset)* |
| `SF_AISOC_INGEST_URL` / `SF_AISOC_INGEST_TOKEN` | Optional AiSOC batch-ingest endpoint and tenant-scoped bearer token; both are required to enable forwarding | *(unset)* |
| `SF_AISOC_CONNECTOR_ID` / `SF_AISOC_CONNECTOR_TYPE` | Connector identity used for forwarded alerts | `sentinelforge` / `sentinelforge` |
| `SF_RULES_DIR` | Directory containing Sigma YAML rules | `rules/sigma` |
| `SF_GATEWAY_URL` | Windows sensor event-ingest endpoint | `http://127.0.0.1:8080/v1/events` |
| `SF_MTLS_REQUIRED` | Require mutual TLS for gateway ingress and NATS clients | `false` (local development) |
| `SF_GATEWAY_CERT_FILE`, `SF_GATEWAY_KEY_FILE`, `SF_CLIENT_CA_FILE` | Gateway HTTPS server identity and trusted agent CA | *(unset)* |
| `SF_GATEWAY_CA_FILE`, `SF_GATEWAY_CERT_FILE`, `SF_GATEWAY_KEY_FILE` | Windows agent trusted CA and client identity | *(unset)* |
| `SF_NATS_CA_FILE`, `SF_NATS_CERT_FILE`, `SF_NATS_KEY_FILE` | NATS client trusted CA and client identity | *(unset)* |
| `SF_UEBA_BASELINE_PATH` | UEBA baseline JSON file | `data/ueba-baseline.json` |
| `SF_UEBA_BASELINE_SEED` | Trusted newline-delimited events used when no saved baseline exists | *(unset)* |
| `SF_UEBA_WARMUP_OBSERVATIONS` | Per-host events required before anomaly alerts | `25` |
| `SF_UEBA_ANOMALY_THRESHOLD` | Alert score threshold from 0 to 100 | `65` |
| `SF_UEBA_DURABLE_NAME` | JetStream consumer name | `SENTINELFORGE_UEBA` |
| `SF_UEBA_CHECKPOINT_SIZE` | Events persisted before their JetStream acknowledgements | `32` |
| `SF_UEBA_MAX_ENTITY_SCOPES` | Maximum persisted user and process profiles | `10000` |
| `SF_KEV_ENABLED` / `SF_KEV_URL` | Toggle or override the CISA KEV feed used by M6 | `true` / CISA JSON feed |
| `SF_EPSS_URL` | FIRST EPSS API endpoint used for CVEs on incoming alerts | `https://api.first.org/data/v1/epss` |
| `SF_THREAT_INTEL_URLS` | Comma-separated JSON IOC feed URLs | *(unset)* |
| `SF_ASSET_CRITICALITY_JSON` | JSON map of asset labels to criticality values | *(unset)* |
| `SF_CORRELATION_WINDOW_SECONDS` | Rolling M6 incident window | `21600` |
| `SF_ASSISTANT_URL` | Local assistant service base URL used by the gateway proxy | `http://127.0.0.1:8090` |
| `SF_ASSISTANT_BEARER_TOKEN` | Optional shared token between gateway proxy and assistant | *(unset)* |
| `SF_OPA_URL` | OPA server base URL for response policy decisions | `http://127.0.0.1:8181` |
| `SF_CONTROL_TOKENS_JSON` | JSON map of bearer tokens to `{id, role}` principals for control-plane writes | *(unset; writes disabled)* |
| `SF_CONTROL_STATE_PATH` | Local atomic JSON state file for candidates, versions, requests, and audit | `data/control-plane.json` |
| `SF_DETECTION_BIN` | Built Rust detection executable used to validate/replay Sigma rules | `sentinelforge-detection` |
| `SF_RULE_SIGNING_KEY` | Secret of at least 32 bytes used to HMAC-sign approved rule versions | *(unset; approvals disabled)* |

Response-mode and agent-governor settings remain planned. Assistant settings are documented in `assistant/README.md`.

ClickHouse and OPA clients accept `https://` endpoints with system roots, or a custom PEM CA using the variables above. When client certificates are set, the CA and certificate/key pair must be valid and the URL must use HTTPS; invalid TLS configuration fails closed. The default Compose services still use their local HTTP endpoints. Enable TLS on your ClickHouse/OPA servers and set the corresponding `SF_*_URL` and CA variables before enabling TLS for those links.

**Never commit secrets.** Use environment files excluded via `.gitignore`.

## 📊 Evaluation & Benchmarking

See the [evaluation methods and results](evaluation/README.md) for the diskless Linux VM test and isolated ingestion, detection and correlation runs. The following table describes the wider evaluation plan.

**Scenario families:** suspicious process chains, authentication anomalies, persistence creation, suspicious file and network behaviour, multi-stage chains for correlation, and long benign runs for false-positive measurement.

| Metric | Definition |
|---|---|
| **Precision / Recall** | TP/(TP+FP) and TP/(TP+FN) |
| **False-positive rate** | FP/(FP+TN) |
| **Detection latency** | Time from event to alert |
| **Agent overhead** | CPU, RAM, disk and network cost per endpoint |
| **Telemetry coverage** | Comparison against public EDR-telemetry baselines |
| **ATT&CK coverage** | Techniques detected per scenario set |
| **Investigation efficiency** | Time-to-summary with vs. without the assistant |
| **Rule workflow quality** | Candidate pass rate, review rejections, rollbacks |

Future comparisons will separate rules, UEBA and hybrid detection, with correlation on and off.

## 🔐 Security Model of the EDR Itself

An EDR is a high-value target, so its own security is a first-class requirement.

| Risk | Mitigation |
|---|---|
| Rogue or spoofed agent | Enrolment tokens, per-agent credentials, mTLS |
| Agent tampering or kill | Restricted service access, recovery, executable pin, degraded heartbeats and overdue check-ins |
| Malicious or bad updates | Ed25519 release signature, staged agent upgrade, version floor and rollback on readiness failure |
| Telemetry tampering | TLS 1.3 with per-host client certificates and server-side validation |
| Attacks on the AI layer | Telemetry as untrusted data, read-only tools, scoped permissions, logging |
| Unsafe generated rules | Schema validation, replay testing, mandatory human approval |
| Abuse of response actions | RBAC, OPA approval gates, justification, append-only audit |
| Audit tampering | Hash-chained, append-only log |
| Sensitive data exposure | Selective collection, minimisation, access control, retention limits |

## 🗺️ Roadmap

- [x] Architecture and design
- [x] **M1** — Initial event schema (Protobuf), Go gateway and NATS JetStream publishing
- [x] **M2** — Linux eBPF process, file and network sensor slice
- [x] **M3** — Detection engine with Sigma support, event store, basic dashboard
  - [x] ClickHouse event-store consumer
  - [x] Standalone Rust Sigma parsing and evaluation library
  - [x] Read-only local telemetry dashboard with recent event evidence
  - [x] Connect detection evaluation to JetStream and publish matches to the durable alerts stream
  - [x] Persist alerts in ClickHouse and show them in the dashboard
  - [x] Build the React alert dashboard and investigation workflows
- [x] **M4** — Windows agent: ETW telemetry
  - [x] Process-start, file create/delete/write, TCP/UDP network and logon telemetry forwarded to gateway
  - [x] Windows service entry point, stop/shutdown handling and foreground lab mode
- [x] **M5** — UEBA baselines and explainable anomaly scoring
  - [x] Python event feature extraction and in-memory per-host/per-user/per-image categorical baselines
  - [x] Versioned JSON baseline save/load with atomic file replacement
  - [x] Bounded per-image launch-time, parent-image, file-action and network-destination profiles
  - [x] Offline labeled-event metrics: precision, recall, false-positive rate and readiness coverage
  - [x] Synthetic labeled demo baseline/scenario dataset and offline evaluation CLI
  - [x] Durable JetStream event consumer with evidence-linked UEBA alert publishing
- [x] **M6** — Enrichment, ATT&CK mapping and attack-chain correlation
  - [x] Live JetStream enrichment and incident snapshot workers
  - [x] Configurable JSON IOC feeds, CISA KEV, and FIRST EPSS lookups
  - [x] MITRE ATT&CK technique resolution and tactic mapping
  - [x] Bounded alert clustering and incident publication to JetStream
- [x] **M7** — AI assistant with read-only tools and citations
  - [x] Read-only retrieval of recent events, alerts, and incidents through gateway APIs
  - [x] Alert explanation workflow for stored rule/anomaly evidence
  - [x] Evidence-bound model answers with checked event-ID citations and JSONL audit
  - [x] Incident retrieval, explain-alert workflow, and dashboard chat integration
- [x] **M8** — Adaptive rule lifecycle, control plane, OPA response gates
  - [x] Rust Sigma validation and positive/benign replay through the production evaluator
  - [x] Analyst candidate workflow, separate approver, immutable HMAC-signed versions, and rollback records
  - [x] Role-token protected Go control-plane writes and hash-chained audit verification
  - [x] OPA-gated response requests with fail-closed approvals and no action executor
- [ ] **M9** — Hardening: mTLS everywhere, signed updates, self-protection, Windows driver
  - [x] Optional fail-closed mTLS for Windows agent → gateway, gateway/event-store → NATS, and Rust/Python JetStream workers
  - [x] Ed25519-signed update artifact manifests with digest verification utility
  - [x] Windows service SID and crash-recovery hardening helper
  - [x] Separate agent and mainframe packages, certificate-bound identities, bounded offline storage and sensor check-ins
  - [x] Distinct per-service certificates for native NATS, ClickHouse and OPA links, tested in the isolated package suite
  - [x] Signed package download to a staging directory with operator-managed trust key rotation
  - [x] Native assistant, evidence and model links with separate mutual TLS identities
  - [x] Automated staged agent installation, rollback and minimum-version enforcement
  - [x] Service permissions, executable integrity checks, and optional Windows image-load driver source with WDK build and INF checks
  - [ ] Microsoft driver signing, privileged driver validation and tamper resistance against privileged attackers
- [ ] **M10** — Benchmarks, documentation, first public release
  - [x] Native deployment guide, package validation and synthetic loopback timings
  - [x] Windows agent, Linux agent and Linux mainframe release candidate with signed checksums
  - [x] Privileged Linux eBPF guest validation, ten-minute sensor measurements and five-minute marker detection run
  - [ ] Native service acceptance on the supported OS matrix, signed driver qualification and stable release

**Future ideas:** macOS agent (Endpoint Security Framework), Sigma import/export tooling, ATT&CK coverage heatmap, multi-tenant mode, richer response playbooks, memory-scanning with YARA.

## 🤝 Contributing

Contributions, ideas and security reviews are welcome once the core is in place. Until then, feel free to open an issue to discuss architecture or propose components. Please do **not** submit offensive tooling or code intended for unauthorised use.

Suggested workflow: fork → feature branch → tests → pull request. A `CONTRIBUTING.md` and `SECURITY.md` (responsible disclosure) will be added.

## 📜 License & Disclaimer

Licensed under the **Apache License 2.0**. See [`LICENSE`](LICENSE).

SentinelForge is an early-stage, community-driven security project provided *as is*, without warranty, and is not a certified or production-ready product. The authors are not responsible for misuse. Use it only on systems you are authorised to monitor and test.

---

<div align="center">

**Built for defenders 🛡️**

</div>
