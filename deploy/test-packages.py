"""End-to-end test of the two native Linux packages. No host installation or kernel attach."""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import secrets
import socket
import ssl
import subprocess as sp
import tarfile
import tempfile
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


def main(work):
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
                for setting, file in (("CA", "ca.crt"), ("CERT", "client.crt"), ("KEY", "client.key")):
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
        overview = get("/overview")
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
            "PASS: readiness, host binding, heartbeat, mTLS isolation, deduplication, storage, detection, correlation and overview"
        )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        main(Path(d))
