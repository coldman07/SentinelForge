# Default Sigma detections

The detection worker loads these 16 rules at startup. Compose mounts `rules/sigma/` read-only. New native installations copy the same files to `/opt/sentinelforge/rules/`. The agent collects telemetry; it needs no rule files.

## Get a first detection

- **Compose lab:** open [Overview](http://127.0.0.1:8080/), choose **Test Sigma rules**, then **Send 16 test events**. Select **View detections** after the counter reaches 16. The control also appears in the Overview footer. Set `SF_LAB_EXAMPLES=false` and recreate the gateway to hide it.
- **CLI:** from the repository root run `python3 rules/demo.py` or `py -3.11 rules/demo.py` on Windows. This standard-library script waits for local readiness, sends the same examples and checks each event ID and rule ID in the alert API. It prints the search term for that run.
- **Enrolled Windows or Linux endpoint:** use a text editor to create `sentinelforge-test.txt` in a new temporary directory. Type a line, save it and search **Detections** for that filename. The informational rule requires a write. Open the record and confirm the real host, path and provider. Remove the test file when done.

The first two options create persistent test records under `sf-lab-*` host IDs. Each run has unique IDs and current timestamps. They send JSON only. Use a separate development stack because records enter normal storage, UEBA, correlation and configured alert forwarding. No synthetic events are submitted automatically. The native mainframe's console rejects event submissions.

## Catalog

| Platform | Rule | Level | Review first |
|---|---|---|---|
| Linux | [SSH authorized keys](sigma/linux-authorized-keys.yml) | Medium | Key provisioning and rotation |
| Linux | [Cron configuration](sigma/linux-cron-change.yml) | Medium | Approved schedules and package updates |
| Linux | [Global loader preload](sigma/linux-loader-preload.yml) | High | Approved instrumentation |
| Linux | [Security log deletion or truncation](sigma/linux-security-log-loss.yml) | Medium | Log rotation window |
| Linux | [Execution from `/dev/shm`](sigma/linux-shared-memory-exec.yml) | High | Expected temporary helpers |
| Linux | [Sudo policy](sigma/linux-sudoers-change.yml) | High | Access change tickets |
| Linux | [Local systemd service or override](sigma/linux-systemd-service.yml) | Medium | Service deployments |
| Windows | [Administrator remote interactive logon](sigma/windows-administrator-rdp.yml) | Medium | Source and maintenance window |
| Windows | [Security or System log deletion](sigma/windows-event-log-deletion.yml) | High | Approved recovery work |
| Windows | [Hosts file modification](sigma/windows-hosts-file.yml) | Medium | Development and network tools |
| Windows | [Execution from Public or Windows Temp](sigma/windows-public-exec.yml) | Medium | Installer and process identity |
| Windows | [Script host TCP connection](sigma/windows-script-host-network.yml) | Medium | Destination and approved scripts |
| Windows | [Startup-folder executable or script](sigma/windows-startup-folder.yml) | Medium | User and software deployment changes |
| Windows | [Driver loaded from a temporary or public folder](sigma/windows-temporary-driver.yml) | High | Optional kernel provider and installer evidence |
| Windows / Linux | [Reserved test filename](sigma/sentinel-test-file.yml) | Informational | Operator verification |
| Linux | [Demo process marker](sigma/sentinel-demo-marker.yml) | Informational | Synthetic command-line example |

## Coverage and tuning

These are single-event hypotheses with `status: test`. A match warrants review. Severity is a starting point. The evaluator compares strings case-insensitively, including Linux paths. Paths can be truncated or relative, Linux `execve` supplies an executable path without full arguments, and some file operations have separate system calls outside this release's coverage. A single save can produce multiple write or truncate events.

Windows remote logon matching uses Security audit data, logon type 10 and the literal account name `Administrator`. It does not identify renamed or localized accounts by SID. Script host attribution depends on seeing the process start. Live driver matches require the [optional driver](../agent/sensors-windows/driver/README.md); the sample uses a simulated provider. ATT&CK tags describe the behavior under review.

Adjust local rules in a separate reviewed directory and point `SF_RULES_DIR` at it. Restart the detection worker after changes, for example `docker compose -f deploy/docker-compose.yml restart detection` or `sudo systemctl restart sentinelforge@detection`. Check its startup log for the loaded count. Back up local changes before updating a pack.

Run `cargo test --manifest-path detection/Cargo.toml --locked --test endpoint_rules` from the repository root for offline tests. [examples.json](examples.json) supplies one matching event per rule and a patch for a benign control. Tests require unique stable IDs, exactly the intended match, and no match for the control, unrelated action or wrong platform. The native package test also sends every example over authenticated ingestion and checks the stored rule IDs.
