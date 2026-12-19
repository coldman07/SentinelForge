"""Exercise the packaged Linux sensor inside a disposable, diskless QEMU guest."""

import argparse
import json
import re
import shutil
import subprocess as sp
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INIT = """#!/bin/busybox sh
export PATH=/bin
/bin/busybox mount -t proc proc /proc
/bin/busybox --install -s /bin
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tracefs tracefs /sys/kernel/tracing
ip link set lo up
echo sf-qemu-test >/etc/machine-id
echo 'root:x:0:0:root:/:/bin/sh' >/etc/passwd
mkdir /www
echo test >/www/index.html
httpd -p 127.0.0.1:8128 -h /www
ulimit -l unlimited
/sensor >/events 2>/errors &
pid=$!
for i in $(seq 1 60); do
    grep -q 'Watching successful' /errors && break
    kill -0 $pid 2>/dev/null || break
    usleep 100000
done
if ! grep -q 'Watching successful' /errors; then
    echo SF-FAIL
    tail -c 4096 /errors
    poweroff -f
fi
echo SF-START
cat /proc/sys/kernel/osrelease
read start rest </proc/uptime
read -r before </proc/$pid/stat
n=0
while true; do
    /bin/busybox id >/dev/null || break
    echo "file $n" >/tmp/sf-test
    wget -q -O /dev/null http://127.0.0.1:8128/ || break
    n=$((n+1))
    usleep 100000
    read now rest </proc/uptime
    [ $((${now%.*} - ${start%.*})) -lt SECONDS_TO_RUN ] || break
done
sleep 1
read -r after </proc/$pid/stat
read end rest </proc/uptime
echo "SF-STATS $n $start $end"
echo "$before" | awk '{print "SF-BEFORE", $14+$15}'
echo "$after" | awk '{print "SF-AFTER", $14+$15}'
grep VmHWM /proc/$pid/status
kill -TERM $pid
wait $pid
echo "SF-EXIT $?"
tail -c 2048 /errors
wc -c /events
for kind in process file network; do
    grep -c '"category":"'$kind'"' /events | awk -v k=$kind '{print "SF-COUNT", k, $1}'
done
grep '"category":"process"' /events | grep -m1 '/bin/busybox'
grep '"category":"file"' /events | grep -m1 '/tmp/sf-test'
grep '"category":"network"' /events | grep -m1 '8128'
echo SF-END
poweroff -f
"""


def make_initrd(work, package, seconds):
    root = work / "root"
    for folder in ("bin", "etc", "dev", "sys", "proc", "tmp"):
        (root / folder).mkdir(parents=True)
    with tarfile.open(package) as arc:
        sensor = root / "sensor"
        sensor.write_bytes(arc.extractfile("./sentinelforge-agent").read())
        sensor.chmod(0o755)
    busybox = shutil.which("busybox")
    if not busybox:
        raise RuntimeError("Install BusyBox on the build host")
    shutil.copy(busybox, root / "bin/busybox")
    # Inspect ELF headers without executing files from the package on the host.
    libs = sp.check_output(["ldconfig", "-p"], text=True)
    paths = dict(re.findall(r"^\s+(\S+) \(libc6,x86-64\) => (\S+)", libs, re.MULTILINE))
    pending = [sensor, root / "bin/busybox"]
    while pending:
        elf = sp.check_output(["readelf", "-ld", pending.pop()], text=True)
        required = re.findall(r"Shared library: \[(.+?)\]", elf)
        sources = [paths[name] for name in required]
        sources += re.findall(r"Requesting program interpreter: (/.+?)\]", elf)
        for src in sources:
            if not Path(src).is_absolute() or ".." in Path(src).parts or not Path(src).is_file():
                raise ValueError("unexpected ELF dependency path")
            dst = root / src.lstrip("/")
            if not dst.exists():
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(src, dst)
                pending.append(dst)
    (root / "init").write_text(INIT.replace("SECONDS_TO_RUN", str(seconds)), newline="\n")
    (root / "init").chmod(0o755)
    initrd = work / "initrd"
    files = [".", *(str(p.relative_to(root)) for p in sorted(root.rglob("*")))]
    with initrd.open("wb") as out:
        sp.run(
            ["cpio", "--quiet", "-o", "-H", "newc", "--owner=0:0"],
            cwd=root,
            input="\n".join(files) + "\n",
            text=True,
            stdout=out,
            check=True,
        )
    return initrd


def report(log):
    if "SF-END" not in log or "SF-EXIT 0" not in log:
        raise RuntimeError(log[-5000:])
    lines = log.split("SF-START")[-1].strip().splitlines()
    records = [json.loads(line) for line in lines if line.startswith("{")]
    samples = {r["category"]: r for r in records}
    if not (
        samples["process"]["process"]["path"] == "/bin/busybox"
        and samples["file"]["file"]["path"] == "/tmp/sf-test"
        and samples["network"]["network"]["remote_address"] == "127.0.0.1"
        and samples["network"]["network"]["remote_port"] == 8128
    ):
        raise RuntimeError("Missing workload evidence: " + log[-3000:])
    n, start, end = re.search(r"SF-STATS (\d+) ([\d.]+) ([\d.]+)", log).groups()
    elapsed = float(end) - float(start)
    ticks = [int(v) for v in re.findall(r"SF-(?:BEFORE|AFTER) (\d+)", log)]
    if not int(n) or len(ticks) != 2:
        raise RuntimeError("Guest workload did not run")
    return {
        "kernel": lines[0],
        "cycles": int(n),
        "guest_seconds": round(elapsed, 2),
        "events": {k: int(v) for k, v in re.findall(r"SF-COUNT (\w+) (\d+)", log)},
        "peak_rss_kib": int(re.search(r"VmHWM:\s+(\d+)", log)[1]),
        "json_bytes": int(re.search(r"(\d+) /events", log)[1]),
        # Linux x86-64 exposes process times in USER_HZ (100).
        "single_cpu_percent": round((ticks[1] - ticks[0]) / elapsed, 2),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--bios")
    parser.add_argument("--firmware-dir")
    parser.add_argument(
        "--package", type=Path, default=ROOT / "release/sentinelforge-agent-linux-x86_64.tar.gz"
    )
    args = parser.parse_args()
    if not 2 <= args.seconds <= 3600:
        parser.error("choose 2–3600 seconds")
    with tempfile.TemporaryDirectory() as tmp:
        initrd = make_initrd(Path(tmp), args.package, args.seconds)
        cmd = [
            "qemu-system-x86_64",
            "-nodefaults",
            "-no-user-config",
            "-no-reboot",
            "-display",
            "none",
            "-nic",
            "none",
            "-serial",
            "stdio",
            "-machine",
            "pc",
            "-accel",
            "tcg",
            "-cpu",
            "max",
            "-m",
            "768M",
            "-kernel",
            args.kernel,
            "-initrd",
            initrd,
            "-append",
            "console=ttyS0 loglevel=3 panic=1 rdinit=/init",
        ]
        if args.bios:
            cmd.extend(["-bios", args.bios])
        if args.firmware_dir:
            cmd.extend(["-L", args.firmware_dir])
        result = sp.run(cmd, text=True, stdout=sp.PIPE, timeout=120 + args.seconds * 4, check=True)
        measured = report(result.stdout)
        if measured["guest_seconds"] < args.seconds - 1:
            raise RuntimeError("Guest workload ended early")
        print(json.dumps(measured, indent=2))


if __name__ == "__main__":
    main()
