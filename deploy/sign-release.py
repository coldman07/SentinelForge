"""Validate the three release archives and sign a deterministic checksum list."""

import argparse
import hashlib
import io
import json
import re
import subprocess
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "release"
ASSETS = {
    "sentinelforge-agent-linux-x86_64.tar.gz": {
        "sentinelforge-agent",
        "install.sh",
        "sentinelforge-agent.service",
    },
    "sentinelforge-agent-windows-x86_64.zip": {
        "sentinelforge-windows-sensor.exe",
        "install.ps1",
        "harden-service.ps1",
    },
    "sentinelforge-mainframe-linux-x86_64.tar.gz": {
        "bin/gateway",
        "bin/event-store",
        "bin/detection",
        "install.sh",
        "issue-identity.sh",
        "issue-backend.sh",
        "sentinelforge.target",
        "sentinelforge@.service",
        "python-version",
    },
}


def inspect(name, data, *, certifi=False):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name:
        raise ValueError(f"unsafe archive path: {name}")
    # The HTTP client ships certifi's public trust anchors. Restrict this
    # exception to that one wheel member and certificate-only PEM blocks.
    public_roots = (
        certifi
        and name == "certifi/cacert.pem"
        and set(re.findall(rb"-----BEGIN ([^-]+)-----", data)) == {b"CERTIFICATE"}
    )
    if not public_roots and (
        path.suffix.lower() in {".key", ".crt", ".pem", ".pfx", ".env", ".db"} or path.name == ".env"
    ):
        raise ValueError(f"unexpected credential or state file: {name}")
    if re.search(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----\r?\n", data):
        raise ValueError(f"unexpected private key in {name}")
    if name.endswith(".whl"):
        with zipfile.ZipFile(io.BytesIO(data)) as wheel:
            for item in wheel.namelist():
                inspect(item, wheel.read(item), certifi=path.name.startswith("certifi-"))
    return str(path)


def checksum(name):
    path = OUT / name
    blob = path.read_bytes()
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            files = [inspect(item, archive.read(item)) for item in archive.namelist()]
            check_agent(archive.read, "sentinelforge-windows-sensor.exe", "sf-update.exe")
    else:
        with tarfile.open(fileobj=io.BytesIO(blob)) as archive:
            files = []
            for item in archive:
                if item.isdir():
                    continue
                if not item.isfile():
                    raise ValueError(f"unexpected archive entry: {item.name}")
                files.append(inspect(item.name, archive.extractfile(item).read()))
            if name.startswith("sentinelforge-agent-"):
                check_agent(
                    lambda entry: archive.extractfile("./" + entry).read(),
                    "sentinelforge-agent",
                    "sf-update",
                )
            else:
                rules = ROOT / "rules/sigma"
                expected = {
                    f"rules/{p.relative_to(rules).as_posix()}": p
                    for p in rules.rglob("*")
                    if p.is_file() and p.suffix.lower() in (".yaml", ".yml")
                }
                if {f for f in files if f.startswith("rules/")} != set(expected) or not expected:
                    raise ValueError("mainframe rule inventory differs from the checkout")
                for entry, source in expected.items():
                    body = archive.extractfile("./" + entry).read()
                    if body.replace(b"\r\n", b"\n") != source.read_bytes().replace(b"\r\n", b"\n"):
                        raise ValueError(f"stale rule: {entry}")
    if len(set(files)) != len(files) or not (ASSETS[name] | {"README.md", "LICENSE"}).issubset(files):
        raise ValueError(f"missing or duplicate files: {name}")
    return f"{hashlib.sha256(blob).hexdigest()}  {name}\n"


def check_agent(read, sensor, updater):
    expected = {
        "version": (ROOT / "agent/VERSION").read_text().strip(),
        "sha256": hashlib.sha256(read(sensor)).hexdigest(),
    }
    if (
        json.loads(read("agent.json")) != expected
        or read("release.pub") != (ROOT / "deploy/release.pub").read_bytes()
    ):
        raise ValueError("agent pin or release key mismatch")
    if not read(updater):
        raise ValueError("empty update utility")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("signing_key", type=Path)
    args = parser.parse_args()
    if args.tag != (ROOT / "agent/VERSION").read_text().strip():
        raise ValueError("release tag differs from agent/VERSION")
    key = args.signing_key.resolve(strict=True)
    if key.is_relative_to(ROOT):
        raise ValueError("keep the private signing key outside the repository")
    lines = "".join(checksum(name) for name in sorted(ASSETS))
    sums = OUT / "SHA256SUMS"
    signature = OUT / "SHA256SUMS.json"
    sums.write_bytes(lines.encode("ascii"))
    tool = ["go", "run", "./cmd/update-verify"]
    subprocess.run([*tool, "sign", sums, args.tag, key, signature], cwd=ROOT / "gateway", check=True)
    subprocess.run(
        [*tool, "verify", sums, ROOT / "deploy/release.pub", signature], cwd=ROOT / "gateway", check=True
    )
    print(lines, end="")


if __name__ == "__main__":
    main()
