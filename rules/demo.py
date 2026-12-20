"""Replay synthetic Sigma examples into the local Compose lab and check stored matches."""

import datetime as dt
import http.client
import json
import time
import uuid
from pathlib import Path


def examples(run_id, host_id=None):
    cases = json.loads(Path(__file__).with_name("examples.json").read_text(encoding="utf-8"))
    for name, case in cases.items():
        os_name = case["os"]
        event = {
            "event_id": str(uuid.uuid4()),
            "timestamp": dt.datetime.now(dt.UTC).isoformat(),
            "host": {
                "host_id": host_id or f"{run_id}-{os_name}",
                "os": os_name,
                "os_version": "synthetic",
                "agent_version": "sigma-demo",
            },
            "category": case["category"],
            "action": case["action"],
            case["category"]: case["positive"],
            "raw": {"source": run_id, "provider": case.get("provider", "synthetic")},
            "schema_version": "1.0",
        }
        yield name, case["id"], event


def request(method, path, status, event=None):
    # The demo never accepts a remote URL, uses a proxy or follows redirects.
    connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=5)
    try:
        body = json.dumps(event).encode() if event else None
        connection.request(method, path, body, {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status != status:
            raise RuntimeError(f"{method} {path}: HTTP {response.status}; check the local Compose lab")
        data = response.read()
        return json.loads(data) if data else None
    finally:
        connection.close()


def main():
    run_id = "sf-lab-" + uuid.uuid4().hex[:12]
    print("Waiting for the local Compose lab on 127.0.0.1:8080…", flush=True)
    deadline = time.monotonic() + 45
    while True:
        try:
            request("GET", "/readyz", 204)
            break
        except (OSError, http.client.HTTPException, RuntimeError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)
    print(f"Sending synthetic examples. Dashboard search: {run_id}", flush=True)
    pending = {}
    for name, rule_id, event in examples(run_id):
        request("POST", "/v1/events", 202, event)
        pending[event["event_id"]] = (name, rule_id)
    total = len(pending)
    deadline = time.monotonic() + 30
    while pending and time.monotonic() < deadline:
        for alert in request("GET", f"/v1/alerts?limit=100&q={run_id}", 200):
            event_id = alert["event_id"]
            if event_id in pending and pending[event_id][1] in alert["rule_ids"]:
                name, _ = pending.pop(event_id)
                print(f"  matched  {name}")
        if pending:
            time.sleep(0.5)
    if pending:
        missing = ", ".join(name for name, _ in pending.values())
        raise RuntimeError(
            f"Missing matches: {missing}. Check the detection worker and restart after rule changes."
        )
    print(f"Verified {total} matches. Open http://127.0.0.1:8080/#alerts and search for {run_id}.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, http.client.HTTPException, RuntimeError) as exc:
        raise SystemExit(f"Sigma demo failed: {exc}") from None
