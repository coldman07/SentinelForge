"""Native service test for disposable GitHub-hosted runners, using loopback only."""

import http.server
import json
import os
import platform
import shutil
import socket
import ssl
import subprocess as sp
import tempfile
import threading
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"


def issue(work, host):
    tool = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"

    def openssl(*args):
        sp.run([tool, *args], cwd=work, check=True, stdout=sp.DEVNULL, stderr=sp.PIPE)

    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    openssl(
        "req",
        "-x509",
        *key,
        "-days",
        "1",
        "-subj",
        "/CN=test",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-keyout",
        "ca.key",
        "-out",
        "ca.crt",
    )
    for idx, role in enumerate(("server", "agent"), 1):
        usage = "serverAuth" if role == "server" else "clientAuth"
        san = "IP:127.0.0.1" if role == "server" else "URI:urn:sentinelforge:host:" + host
        (work / "ext").write_text(
            f"extendedKeyUsage={usage}\nsubjectAltName={san}\nbasicConstraints=CA:FALSE\n"
        )
        openssl("req", "-new", *key, "-subj", "/CN=" + role, "-keyout", role + ".key", "-out", "req.csr")
        openssl(
            "x509",
            "-req",
            "-in",
            "req.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-set_serial",
            str(idx),
            "-extfile",
            "ext",
            "-days",
            "1",
            "-out",
            role + ".crt",
        )


def exercise(work):
    # Do not print, upload or retain any event bodies. Match only the workload.
    host = os.environ["COMPUTERNAME"] if WINDOWS else Path("/etc/machine-id").read_text().strip()
    issue(work, host)
    observed = {kind: threading.Event() for kind in ("heartbeat", "process", "file", "network")}
    version = (ROOT / "agent/VERSION").read_text().strip()
    previous = os.getenv("SF_UPGRADE_FROM")
    old_heartbeat = threading.Event()
    stage = ROOT / "release"
    source = stage / "previous" if previous else stage
    name = "whoami.exe" if WINDOWS else "/usr/bin/id"
    probe = work / "sentinelforge-test.txt"
    short_probe = work / "sf-short-marker.txt"
    short_seen = threading.Event()
    categories = {kind: threading.Event() for kind in ("file", "network")}
    file_checks = {kind: threading.Event() for kind in ("marker", "write", "workdir", "python", "child")}

    class Receiver(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def reply(self, code):
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            valid = self.path == "/healthz" and self.headers.get("X-SentinelForge-Host") == host
            self.reply(204 if valid else 403)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 1048576:
                self.reply(400)
                return
            data = json.loads(self.rfile.read(length))
            if self.path == "/v1/heartbeat":
                if previous and data["host_id"] == host and data["version"] == previous:
                    old_heartbeat.set()
                if data["host_id"] == host and data["version"] == version:
                    observed["heartbeat"].set()
                self.reply(204)
                return
            for item in data if isinstance(data, list) else [data]:
                if item["host"]["host_id"] != host:
                    self.reply(403)
                    return
                if item["host"]["agent_version"] != version:
                    continue
                if item.get("process", {}).get("path", "").lower().endswith(name):
                    observed["process"].set()
                kind = item.get("category")
                if kind in categories:
                    categories[kind].set()
                path = item.get("file", {}).get("path", "").lower()
                if kind == "file":
                    if item.get("action") == "write":
                        file_checks["write"].set()
                    if work.name.lower() in path:
                        file_checks["workdir"].set()
                    process = item["file"].get("process", {})
                    if process.get("pid") == os.getpid():
                        file_checks["python"].set()
                    if path.endswith("sf-child-marker.txt"):
                        file_checks["child"].set()
                    if path.endswith(probe.name):
                        file_checks["marker"].set()
                        if item.get("action") == "write":
                            observed["file"].set()
                if path.endswith(short_probe.name):
                    short_seen.set()
                if item.get("network", {}).get("remote_port") == port:
                    observed["network"].set()
            self.reply(202)

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as server, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(3)
        port = listener.getsockname()[1]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(work / "server.crt", work / "server.key")
        ctx.load_verify_locations(cafile=work / "ca.crt")
        ctx.verify_mode = ssl.CERT_REQUIRED
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"https://127.0.0.1:{server.server_port}/v1/events"
        pkg = work / "package"
        pkg.mkdir()
        if WINDOWS:
            updater = [Path(os.environ["ProgramFiles"]) / "SentinelForge Agent/sf-update.exe"]
            with zipfile.ZipFile(source / "sentinelforge-agent-windows-x86_64.zip") as archive:
                archive.extractall(pkg)
            install = [
                "powershell",
                "-NoProfile",
                "-File",
                pkg / "install.ps1",
                "-GatewayUrl",
                url,
                "-IdentityDir",
                work,
            ]
            stop = [
                "powershell",
                "-NoProfile",
                "-Command",
                "Stop-Service SentinelForgeWindowsSensor -ErrorAction Stop",
            ]
        else:
            updater = ["sudo", "/usr/local/sbin/sf-update"]
            sp.run(
                ["tar", "xzf", source / "sentinelforge-agent-linux-x86_64.tar.gz", "-C", pkg], check=True
            )
            install = ["sudo", "bash", pkg / "install.sh", url, work]
            stop = ["sudo", "systemctl", "stop", "sentinelforge-agent"]
        try:
            sp.run(install, check=True, timeout=90)
            if previous:
                if not old_heartbeat.wait(45):
                    raise RuntimeError("missing pre-upgrade heartbeat")
                sp.run([*updater, "apply", version, stage], check=True, timeout=180)
                sp.run([*updater, "check-installed"], check=True, timeout=15)
                replay = sp.run(
                    [*updater, "apply", previous, source], capture_output=True, timeout=30, check=False
                )
                if replay.returncode == 0 or b"newer semantic version" not in replay.stderr:
                    raise RuntimeError("downgrade rejection check failed")
                print(f"Upgrade {previous} to {version} passed; replay rejected", flush=True)
            if not observed["heartbeat"].wait(45):
                raise RuntimeError("missing authenticated heartbeat")
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline and not all(v.is_set() for v in observed.values()):
                sp.run([name], check=True, stdout=sp.DEVNULL)
                if not WINDOWS:
                    sp.run(
                        ["/usr/bin/tee", work / "sf-child-marker.txt"],
                        input=b"file test\n",
                        stdout=sp.DEVNULL,
                        check=True,
                    )
                # A Python timeout makes connect nonblocking (EINPROGRESS).
                # The Linux probe reports only synchronous connect successes.
                with probe.open("w") as marker:
                    marker.write("sentinelforge service test\n")
                    marker.flush()
                    short_probe.write_text("short-lived file\n")
                    with socket.create_connection(("127.0.0.1", port), timeout=None):
                        conn, _ = listener.accept()
                        conn.close()
                    # Keep the marker descriptor stable during /proc resolution.
                    observed["file"].wait(0.5)
                time.sleep(0.5)
            results = {k: v.is_set() for k, v in observed.items()}
            print(platform.system(), platform.release(), "native service", results, flush=True)
            print("Short-lived marker:", short_seen.is_set(), flush=True)
            print("File observations:", {k: v.is_set() for k, v in file_checks.items()}, flush=True)
            if not all(results.values()):
                print("Received categories:", {k: v.is_set() for k, v in categories.items()}, flush=True)
                raise RuntimeError("incomplete native coverage")
        finally:
            sp.run(stop, check=True, timeout=60)
            server.shutdown()


if __name__ == "__main__":
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("SF_TEST_RUNNER") != "github-hosted":
        raise SystemExit("This test installs services. Use a disposable GitHub-hosted runner.")
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp))
