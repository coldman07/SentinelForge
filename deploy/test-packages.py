"""End-to-end test of the two native Linux packages. No host installation or kernel attach."""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import http.server
import json
import math
import os
import runpy
import secrets
import socket
import ssl
import subprocess as sp
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def unpack(name, destination):
    with tarfile.open(ROOT / "release" / f"sentinelforge-{name}-linux-x86_64.tar.gz") as archive:
        assert not any(x.name.endswith(".key") for x in archive)
        archive.extractall(destination, filter="data")


@contextlib.contextmanager
def container(image, port, *args, env=None, mounts=None):
    cmd = ["docker", "run", "-d", "-p", f"127.0.0.1::{port}"]
    for src, dst in (mounts or {}).items():
        cmd.extend(["-v", f"{src}:{dst}:ro"])
    for key in env or {}:
        cmd.extend(["-e", key])
    cid = sp.check_output([*cmd, image, *args], env={**os.environ, **(env or {})}, text=True).strip()
    try:
        address = sp.check_output(["docker", "port", cid, str(port)], text=True)
        yield address.strip()
    except Exception:
        sp.run(["docker", "logs", "--tail", "8", cid], check=False)
        raise
    finally:
        sp.run(["docker", "rm", "-fv", cid], check=True, stdout=sp.DEVNULL)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return f"127.0.0.1:{sock.getsockname()[1]}"


def wait_for(check, message):
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except OSError:
            pass
        time.sleep(0.25)
    raise RuntimeError(message)


@contextlib.contextmanager
def model_fixture(identity):
    """An mTLS chat-completions fixture that cites the first actual evidence ID."""

    class Model(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            evidence = json.loads(request["messages"][-1]["content"])["evidence"]
            citation = evidence[0]["event_id"]
            body = json.dumps({"choices": [{"message": {"content": f"Test [{citation}]"}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(identity / "server.crt", identity / "server.key")
    ctx.load_verify_locations(cafile=identity / "ca.crt")
    ctx.verify_mode = ssl.CERT_REQUIRED
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model) as server:
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"https://127.0.0.1:{server.server_port}/v1/chat/completions"
        finally:
            server.shutdown()
            worker.join()


def benchmark(seconds, event, send_batch, get):
    """Sequential batches with one expected marker each; time through visible evidence."""
    ack, visible = [], []
    expected = set()
    benchmark_seed_ids = {a["event_id"] for a in get("/alerts")}
    assert len(benchmark_seed_ids) == 2
    began = time.perf_counter()
    while time.perf_counter() - began < seconds:
        batch = [
            dict(event, event_id=str(uuid.uuid4()), timestamp=dt.datetime.now(dt.UTC).isoformat())
            for _ in range(32)
        ]
        batch[-1]["process"] = dict(event["process"], command_line="test --sentinelforge-demo-marker")
        marker = batch[-1]["event_id"]
        expected.add(marker)
        tick = time.perf_counter()
        send_batch(batch)
        ack.append(time.perf_counter() - tick)
        wait_for(
            lambda marker=marker: any(a["event_id"] == marker for a in get("/alerts?limit=10")),
            "batch marker",
        )
        visible.append(time.perf_counter() - tick)
    elapsed = time.perf_counter() - began
    total = 32 * len(expected)
    wait_for(lambda: get("/overview")["hosts"][0]["events"] == total + 122, "benchmark storage")
    # Compare the full marker IDs to the resulting alerts to catch extra matches.
    observed = set()
    for offset in range(0, total + 3, 100):
        page = get(f"/alerts?offset={offset}")
        observed.update(a["event_id"] for a in page)
        if len(page) < 100:
            break
    assert observed == expected | benchmark_seed_ids, (len(observed), len(expected) + 2)

    def percentiles(values):
        ordered = sorted(values)
        return {
            f"p{n}": round(ordered[math.ceil(n * len(ordered) / 100) - 1] * 1000, 1) for n in (50, 95, 99)
        }

    print(
        json.dumps(
            {
                "events": total,
                "markers": len(expected),
                "elapsed_seconds": round(elapsed, 2),
                "events_per_second": round(total / elapsed, 1),
                "ack_ms": percentiles(ack),
                "visible_ms": percentiles(visible),
                "poll_interval_ms": 250,
            },
            sort_keys=True,
        )
    )


def main(work, seconds):
    server, agent = work / "mainframe", work / "endpoint"
    unpack("mainframe", server)
    unpack("agent", agent)
    sp.run(["python3", "-m", "venv", work / "venv"], check=True)
    venv = work / "venv/bin"
    sp.run(
        [
            venv / "pip",
            "install",
            "-q",
            "--no-index",
            "--find-links",
            server / "wheels",
            "sentinelforge-correlation",
            "sentinelforge-ueba",
            "sentinelforge-assistant",
        ],
        check=True,
    )
    sp.run([venv / "pip", "check"], check=True)
    issue = ["bash", server / "issue-identity.sh"]
    host = Path("/etc/machine-id").read_text().strip()
    sp.run([*issue, "init", work / "issuer"], check=True)
    for role, name in (("server", "127.0.0.1"), ("agent", host)):
        sp.run([*issue, role, work / "issuer", name, work / role], check=True)
    identity = work / "agent"
    tls = ssl.create_default_context(cafile=identity / "ca.crt")
    tls.load_cert_chain(identity / "agent.crt", identity / "agent.key")
    untrusted = ssl.create_default_context(cafile=identity / "ca.crt")
    console, ingress = port(), port()
    base = f"http://{console}/v1"
    url = f"https://{ingress}/v1/events"
    password = secrets.token_hex(16)
    token = secrets.token_urlsafe(32)
    pki = work / "backend"
    sp.run(["bash", server / "issue-backend.sh", pki], check=True, stdout=sp.DEVNULL, stderr=sp.PIPE)
    # Temporary Docker server identities are under a private 0700 test root.
    # Bind only each server's own directory to its image's service UID.
    for folder in (pki / "servers").iterdir():
        folder.chmod(0o755)
        for file in folder.iterdir():
            file.chmod(0o644)
    nats_config = work / "nats.conf"
    nats_config.write_text((server / "nats.conf").read_text().replace("127.0.0.1:4222", "0.0.0.0:4222"))
    db_identity = pki / "clients/gateway/clickhouse"
    db_tls = ssl.create_default_context(cafile=db_identity / "ca.crt")
    db_tls.minimum_version = ssl.TLSVersion.TLSv1_3
    db_tls.load_cert_chain(db_identity / "client.crt", db_identity / "client.key")
    with contextlib.ExitStack() as stack:
        assistant, evidence = port(), port()
        model_url = stack.enter_context(model_fixture(pki / "servers/model"))
        bus = stack.enter_context(
            container(
                "nats:2.14.9-alpine",
                4222,
                "-c",
                "/etc/nats/nats.conf",
                mounts={nats_config: "/etc/nats/nats.conf", pki / "servers/nats": "/etc/nats/tls"},
            )
        )
        db = stack.enter_context(
            container(
                "clickhouse/clickhouse-server:26.8",
                8444,
                env={"CLICKHOUSE_USER": "sentinelforge", "CLICKHOUSE_PASSWORD": password},
                mounts={
                    server / "clickhouse.xml": "/etc/clickhouse-server/config.d/tls.xml",
                    pki / "servers/clickhouse": "/etc/clickhouse-server/tls",
                },
            )
        )
        opa = stack.enter_context(
            container(
                "openpolicyagent/opa:1.22.0",
                8181,
                "run",
                "--server",
                "--addr=0.0.0.0:8181",
                "--authentication=tls",
                "--authorization=basic",
                "--min-tls-version=1.3",
                "--tls-cert-file=/tls/server.crt",
                "--tls-private-key-file=/tls/server.key",
                "--tls-ca-cert-file=/tls/ca.crt",
                "/response.rego",
                "/opa-authz.rego",
                mounts={
                    server / "response.rego": "/response.rego",
                    server / "opa-authz.rego": "/opa-authz.rego",
                    pki / "servers/opa": "/tls",
                },
            )
        )
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(work),
            "SF_CLICKHOUSE_USER": "sentinelforge",
            "SF_CLICKHOUSE_PASSWORD": password,
            "SF_CLICKHOUSE_URL": f"https://{db}",
            "SF_NATS_URL": f"tls://{bus}",
            "SF_MTLS_REQUIRED": "true",
            "SF_OPA_URL": f"https://{opa}",
            "SF_EVIDENCE_ADDR": evidence,
            "SF_ASSISTANT_ADDR": assistant,
            "SF_ASSISTANT_URL": f"https://{assistant}",
            "SF_ASSISTANT_MODEL_URL": model_url,
            "SF_GATEWAY_URL": f"https://{evidence}",
            "SF_CONTROL_TOKENS_JSON": json.dumps({token: {"id": "test", "role": "analyst"}}),
            "SF_AGENT_ADDR": ingress,
            "SF_GATEWAY_ADDR": console,
            "SF_GATEWAY_CERT_FILE": work / "server/server.crt",
            "SF_GATEWAY_KEY_FILE": work / "server/server.key",
            "SF_CLIENT_CA_FILE": work / "server/ca.crt",
            "SF_RULES_DIR": server / "rules",
            "SF_KEV_ENABLED": "false",
        }

        def launch(binary, role=None):
            service_env = env.copy()
            for folder in (pki / "clients" / (role or binary.name)).iterdir():
                prefix = "SF_" + folder.name.upper()
                leaf = "server" if (folder / "server.key").exists() else "client"
                for setting, file in (("CA", "ca.crt"), ("CERT", f"{leaf}.crt"), ("KEY", f"{leaf}.key")):
                    service_env[f"{prefix}_{setting}_FILE"] = folder / file
            proc = sp.Popen([binary], env=service_env, cwd=work)

            def shutdown():
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except sp.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise

            stack.callback(shutdown)
            return proc

        def get(path):
            with urllib.request.urlopen(base + path, timeout=3) as r:
                return json.load(r)

        def send(event, endpoint=url, expected=202):
            req = urllib.request.Request(
                endpoint, json.dumps(event).encode(), {"Content-Type": "application/json"}
            )
            try:
                with urllib.request.urlopen(req, context=tls, timeout=5) as r:
                    status = r.status
            except urllib.error.HTTPError as exc:
                status = exc.code
            assert status == expected, (status, expected)

        wait_for(
            lambda: urllib.request.urlopen(f"https://{db}/ping", context=db_tls, timeout=2).status == 200,
            "ClickHouse startup",
        )
        try:
            urllib.request.urlopen(
                f"https://{db}/ping",
                context=ssl.create_default_context(cafile=db_identity / "ca.crt"),
                timeout=2,
            )
        except (ssl.SSLError, ConnectionResetError):
            pass
        else:
            raise AssertionError("ClickHouse accepted a connection without a client certificate")
        launch(server / "bin/gateway")
        launch(server / "bin/event-store")
        wait_for(lambda: get("/overview")["host_count"] == 0, "store startup")
        wait_for(
            lambda: urllib.request.urlopen(f"http://{console}/readyz", timeout=3).status == 204,
            "gateway readiness",
        )
        policy = urllib.request.Request(
            base + "/response-requests",
            json.dumps(
                {"action": "tag_host", "target": "test", "justification": "Verify policy integration"}
            ).encode(),
            {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(policy, timeout=5) as resp:
            assert resp.status == 201
        assert get("/audit/verify")["valid"]
        workers = [
            launch(server / "bin/detection"),
            launch(venv / "sentinelforge-m6-worker", "correlation"),
            launch(venv / "sentinelforge-ueba", "ueba"),
            launch(venv / "sentinelforge-assistant", "assistant"),
        ]
        sp.run(
            [agent / "sentinelforge-agent", "--check"],
            check=True,
            env={
                "PATH": os.environ["PATH"],
                "SF_MTLS_REQUIRED": "true",
                "SF_GATEWAY_URL": url,
                "SF_GATEWAY_CA_FILE": identity / "ca.crt",
                "SF_GATEWAY_CERT_FILE": identity / "agent.crt",
                "SF_GATEWAY_KEY_FILE": identity / "agent.key",
            },
        )
        try:
            urllib.request.urlopen(url, context=untrusted, timeout=3)
        except (ssl.SSLError, ConnectionResetError):
            pass
        else:
            raise AssertionError("missing client certificate accepted")
        try:
            urllib.request.urlopen(f"https://{ingress}/v1/overview", context=tls, timeout=3)
        except urllib.error.HTTPError as e:
            assert e.code == 404
        else:
            raise AssertionError("console accessible on agent port")
        event = {
            "event_id": str(uuid.uuid4()),
            "timestamp": dt.datetime.now(dt.UTC).isoformat(),
            "host": {"host_id": "wrong", "os": "linux", "agent_version": "test"},
            "category": "process",
            "action": "create",
            "schema_version": "1.0",
            "process": {
                "name": "test",
                "pid": 123,
                "path": "/test",
                "command_line": "test --sentinelforge-demo-marker",
            },
            "raw": {"source": "package-test"},
        }
        send(event, expected=403)
        heartbeat_url = f"https://{ingress}/v1/heartbeat"
        beat = {
            "host_id": "other",
            "version": "test",
            "os": "linux",
            "queued": 12,
            "dropped": 1,
            "delivered": 0,
            "degraded": False,
        }
        send(beat, heartbeat_url, 403)
        assert get("/sensors") == []
        beat["host_id"] = host
        send(beat, heartbeat_url, 204)
        (checkin,) = get("/sensors")
        assert (
            checkin["host_id"] == host
            and checkin["queued"] == 12
            and not checkin["stale"]
            and checkin["received"] > 0
        )
        assert get("/overview")["host_count"] == 0
        event["host"]["host_id"] = host
        send(event, base + "/events", 405)
        start = time.perf_counter()
        send(event)
        send(event)
        event["event_id"] = str(uuid.uuid4())
        send(event)
        wait_for(lambda: len(get("/alerts")) == 2, "detection pipeline")
        detection_seconds = time.perf_counter() - start
        wait_for(lambda: len(get("/incidents")) == 1, "correlation pipeline")
        assert len(get("/events?group=process&hours=24&q=marker")) == 2
        assert get("/incidents")[0]["incident"]["incident"]["alert_count"] == 2
        investigation = urllib.request.Request(
            base + "/assistant/investigate",
            json.dumps({"question": "marker", "event_id": event["event_id"]}).encode(),
            {"Content-Type": "application/json"},
        )

        def cited():
            with urllib.request.urlopen(investigation, timeout=5) as response:
                return any(c["event_id"] == event["event_id"] for c in json.load(response)["citations"])

        wait_for(cited, "assistant, evidence and model mutual TLS")
        for address, role in [(assistant, "assistant"), (evidence, "evidence")]:
            folder = pki / "clients" / ("gateway" if role == "assistant" else "assistant") / role
            try:
                urllib.request.urlopen(
                    f"https://{address}/healthz",
                    context=ssl.create_default_context(cafile=folder / "ca.crt"),
                    timeout=3,
                )
            except (ssl.SSLError, ConnectionResetError):
                pass
            else:
                raise AssertionError(f"missing client certificate accepted at {role}")
        overview = get("/overview")
        assert not overview.get("lab_examples")
        assert overview["host_count"] == 1 and overview["hosts"][0]["events"] == 2
        # More than one API page, from a single consistent baseline.
        event["process"]["command_line"] = "test"
        batches = [[dict(event, event_id=str(uuid.uuid4())) for _ in range(60)] for _ in range(2)]
        start = time.perf_counter()
        for batch in batches:
            send(batch, url + "/batch")
        ack_seconds = time.perf_counter() - start
        wait_for(lambda: get("/overview")["hosts"][0]["events"] == 122, "batched event storage")
        stored_seconds = time.perf_counter() - start
        assert len(get("/events?limit=200")) == 100
        assert len(get("/events?offset=100")) == 22
        assert sum(b["count"] for b in get("/overview")["buckets"] if b["kind"] == "events") == 122
        assert all(p.poll() is None for p in workers)
        print(
            f"Synthetic loopback: two detections visible in {detection_seconds:.3f}s; "
            f"120 events acknowledged in {ack_seconds:.3f}s, visible in {stored_seconds:.3f}s"
        )
        print(
            "PASS: readiness, host binding, heartbeat, mTLS isolation, assistant citations, deduplication, storage, detection, correlation and overview"
        )
        if seconds:
            benchmark(seconds, event, lambda batch: send(batch, url + "/batch"), get)
            assert all(p.poll() is None for p in workers)

        # Keep the timed workload independent of the bundled rule examples.
        examples = runpy.run_path(str(ROOT / "rules/demo.py"))["examples"]
        run_id = "sf-lab-" + uuid.uuid4().hex[:12]
        cases = list(examples(run_id, host))
        rule_names = {
            path.stem for path in (server / "rules").rglob("*") if path.suffix.lower() in (".yml", ".yaml")
        }
        assert rule_names == {c[0] for c in cases}
        expected = {item["event_id"]: [rule_id] for _, rule_id, item in cases}
        send([item for _, _, item in cases], url + "/batch")

        def matched():
            # The 122 preceding events warmed up UEBA. Require both engines to
            # retain evidence for a shared event, in either delivery order.
            alerts = get("/alerts?limit=100&q=" + run_id)
            sigma = [a for a in alerts if a["alert"].get("detection_type", "sigma") == "sigma"]
            ueba = {a["event_id"] for a in alerts if a["alert"].get("detection_type") == "ueba"}
            return (
                len(sigma) == len(expected)
                and {a["event_id"]: a["rule_ids"] for a in sigma} == expected
                and bool(ueba.intersection(expected))
            )

        wait_for(matched, "bundled Sigma rule pack and concurrent UEBA detections")
        print(
            f"PASS: stored all {len(cases)} bundled Sigma matches alongside UEBA via authenticated ingestion"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmark-seconds", type=int, default=0)
    options = parser.parse_args()
    if not 0 <= options.benchmark_seconds <= 3600:
        parser.error("benchmark duration must be 0–3600 seconds")
    with tempfile.TemporaryDirectory() as d:
        main(Path(d), options.benchmark_seconds)
