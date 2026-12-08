#!/usr/bin/env python3
"""Normal (benign) lab traffic for the SNN-IDS data sessions. Standard library only;
runs on Windows, Linux and macOS (Python 3.8+). Launchers: lab/start_normal.ps1 (Windows)
and lab/start_normal.sh (Linux/macOS).

The SNN only sees traffic sent TO the router (input chain), so most actions here talk to the
router: DNS and NTP queries, ping of the gateway, opening the WebFig page, and optional SSH
admin logins (also a rare rejected one, a "hard negative"). Downloads from the file server
make the lab realistic but pass THROUGH the router and are not counted.

Every action is a random (Poisson) process with a mean interval per profile, with idle
breaks like a real user. Every action is logged to a CSV, so a false alarm can later be
matched against what the PCs were doing.

    # PC1 - file server: serve sample files on :8080 and generate its own small traffic
    python3 lab/normal_traffic.py serve --dir lab/files &
    python3 lab/normal_traffic.py run --profile fileserver --router 192.168.88.1

    # PC2 - ordinary user
    python3 lab/normal_traffic.py run --profile user --router 192.168.88.1 \
        --fileserver http://192.168.88.20:8080 --ssh-key ~/.ssh/snn_admin

    # PC3 - Kali while still behaving as a normal user
    python3 lab/normal_traffic.py run --profile kali --router 192.168.88.1 \
        --fileserver http://192.168.88.20:8080

    # see the plan without sending anything
    python3 lab/normal_traffic.py run --profile user --router 192.168.88.1 --dry-run --duration 3600

Stop with Ctrl-C. Change a rate with e.g. --rate dns=5 --rate ping=0 (0 = off).
See lab/NORMAL_TRAFFIC.md for the activities, paths and schedule.
"""
from __future__ import annotations

import argparse
import csv
import heapq
import os
import platform
import random
import socket
import struct
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

# Mean seconds between two actions of a kind (0 = off). Deliberately gentle: normal
# traffic must not look like an attack. Changing these changes what "normal" means
# for the model, so keep them the same for every session.
PROFILES: dict[str, dict[str, float]] = {
    "user":       {"dns": 8, "ntp": 300, "ping": 60, "webfig": 600, "files": 30,
                   "ssh_ok": 900, "ssh_reject": 1800},
    "kali":       {"dns": 12, "ntp": 300, "ping": 90, "webfig": 0, "files": 60,
                   "ssh_ok": 0, "ssh_reject": 0},
    "fileserver": {"dns": 30, "ntp": 300, "ping": 120, "webfig": 0, "files": 0,
                   "ssh_ok": 0, "ssh_reject": 0},
}
ACTIVE_S = (120, 900)     # length of a busy stretch (uniform, seconds)
IDLE_S = (30, 300)        # length of an idle break (uniform, seconds)
IDLE_KEEP = ("ntp",)      # background actions that continue during idle breaks

DNS_NAMES = ["files.lab", "router.lab", "printer.lab", "intranet.lab", "time.lab",
             "updates.example.com", "www.example.org", "mail.example.net"]


# ----------------------------------------------------------------- packets (no deps)

def dns_query(name: str, txid: int) -> bytes:
    """Minimal DNS A query (RFC 1035)."""
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)     # recursion desired
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return header + qname + struct.pack(">HH", 1, 1)               # type A, class IN


def ntp_request() -> bytes:
    """48-byte SNTP client request (LI=0, VN=3, Mode=3)."""
    return b"\x1b" + 47 * b"\0"


# ----------------------------------------------------------------- actions

class Actions:
    def __init__(self, args: argparse.Namespace, rng: random.Random):
        self.a, self.rng = args, rng

    def _udp(self, port: int, payload: bytes) -> str:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2)
            s.sendto(payload, (self.a.router, port))
            try:
                s.recvfrom(1024)
                return "reply"
            except socket.timeout:
                return "no reply"

    def dns(self) -> tuple[str, str]:
        name = self.rng.choice(DNS_NAMES)
        return name, self._udp(53, dns_query(name, self.rng.randrange(65536)))

    def ntp(self) -> tuple[str, str]:
        return "ntp", self._udp(123, ntp_request())

    def ping(self) -> tuple[str, str]:
        n = str(self.rng.randint(1, 4))
        system = platform.system()
        if system == "Windows":
            cmd = ["ping", "-n", n, "-w", "1000", self.a.router]       # -w in ms
        elif system == "Darwin":
            cmd = ["ping", "-c", n, "-W", "1000", self.a.router]       # macOS: -W in ms
        else:
            cmd = ["ping", "-c", n, "-W", "1", self.a.router]          # Linux: -W in s
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return f"{n} echo", "ok" if r.returncode == 0 else "fail"

    def webfig(self) -> tuple[str, str]:
        url = f"http://{self.a.router}/"
        with urllib.request.urlopen(url, timeout=5) as r:
            r.read()
        return url, "ok"

    def files(self) -> tuple[str, str]:
        base = self.a.fileserver.rstrip("/")
        with urllib.request.urlopen(base + "/", timeout=5) as r:
            index = r.read().decode(errors="replace")
        names = [line.split('href="')[1].split('"')[0] for line in index.splitlines()
                 if 'href="' in line and not line.split('href="')[1].startswith(("?", "/"))]
        if not names:
            return base, "empty index"
        name = self.rng.choice(names)
        with urllib.request.urlopen(f"{base}/{name}", timeout=30) as r:
            size = len(r.read())
        return name, f"{size} B"

    def _ssh(self, key: str) -> int:
        cmd = ["ssh", "-i", os.path.expanduser(key), "-o", "BatchMode=yes",
               "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new",
               "-o", "IdentitiesOnly=yes", f"{self.a.ssh_user}@{self.a.router}",
               "/system identity print"]
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=20).returncode

    def ssh_ok(self) -> tuple[str, str]:
        rc = self._ssh(self.a.ssh_key)
        return self.a.ssh_user, "ok" if rc == 0 else f"rc={rc}"

    def ssh_reject(self) -> tuple[str, str]:
        """One login with a key the router does not know: like a mistyped password."""
        rc = self._ssh(self.a.ssh_bad_key)
        return self.a.ssh_user, "rejected" if rc != 0 else "UNEXPECTEDLY ACCEPTED"


# ----------------------------------------------------------------- scheduler

def rates_for(args: argparse.Namespace) -> dict[str, float]:
    rates = dict(PROFILES[args.profile])
    for item in args.rate:
        k, v = item.split("=")
        if k not in rates:
            raise SystemExit(f"unknown action {k!r}; known: {sorted(rates)}")
        rates[k] = float(v)
    if not args.fileserver:
        rates["files"] = 0
    if not args.ssh_key:
        rates["ssh_ok"] = 0
    if not args.ssh_bad_key:
        rates["ssh_reject"] = 0
    return rates


def plan(rates: dict[str, float], rng: random.Random, duration: float, t0: float = 0.0):
    """Yield (t, action) in time order: Poisson per action, with idle breaks."""
    heap = [(t0 + rng.expovariate(1 / m), k) for k, m in rates.items() if m > 0]
    heapq.heapify(heap)
    phase_end, active = t0 + rng.uniform(*ACTIVE_S), True
    while heap:
        t, k = heapq.heappop(heap)
        if t - t0 > duration:
            return
        while t >= phase_end:                      # switch busy <-> idle
            active = not active
            phase_end += rng.uniform(*(ACTIVE_S if active else IDLE_S))
        heapq.heappush(heap, (t + rng.expovariate(1 / rates[k]), k))
        if active or k in IDLE_KEEP:
            yield t, k


def run(args: argparse.Namespace) -> None:
    rng = random.Random(args.seed)
    rates = rates_for(args)
    acts = Actions(args, rng)
    log_path = Path(args.log or f"normal_{args.profile}_{socket.gethostname()}_"
                                f"{datetime.now():%Y%m%d_%H%M%S}.csv")
    print(f"profile {args.profile}: " + ", ".join(f"{k} every ~{v:g}s" for k, v in rates.items() if v)
          + f"\nlog: {log_path}   (Ctrl-C to stop)", file=sys.stderr)
    start = time.time()
    if args.dry_run:
        for t, k in plan(rates, rng, args.duration):
            print(f"+{t:8.1f}s  {k}")
        return
    with open(log_path, "a", newline="") as fh:
        w = csv.writer(fh)
        if fh.tell() == 0:
            w.writerow(["ts_iso", "profile", "action", "target", "result"])
        try:
            for t, k in plan(rates, rng, args.duration, t0=start):
                delay = t - time.time()
                if delay > 0:
                    time.sleep(delay)
                try:
                    target, result = getattr(acts, k)()
                except Exception as e:  # one failed action must not stop the session
                    target, result = "", f"error: {e.__class__.__name__}: {e}"
                row = [datetime.now().astimezone().isoformat(timespec="seconds"),
                       args.profile, k, target, result]
                w.writerow(row)
                fh.flush()
                if args.verbose:
                    print(" ".join(map(str, row)), file=sys.stderr)
        except KeyboardInterrupt:
            pass


# ----------------------------------------------------------------- file server

SAMPLE_FILES = {"notatki.txt": 12_000, "raport.pdf": 450_000, "zdjecie.jpg": 2_500_000,
                "prezentacja.pptx": 6_000_000, "instalator.zip": 20_000_000}


def serve(args: argparse.Namespace) -> None:
    import functools
    import http.server

    d = Path(args.dir)
    d.mkdir(parents=True, exist_ok=True)
    for name, size in SAMPLE_FILES.items():
        p = d / name
        if not p.exists():
            p.write_bytes(os.urandom(size))
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(d))
    print(f"serving {d.resolve()} on :{args.port}  (Ctrl-C to stop)", file=sys.stderr)
    http.server.ThreadingHTTPServer(("0.0.0.0", args.port), handler).serve_forever()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="generate normal traffic")
    r.add_argument("--profile", choices=sorted(PROFILES), required=True)
    r.add_argument("--router", required=True, help="router IP (the gateway)")
    r.add_argument("--fileserver", help="e.g. http://192.168.88.20:8080 (omit = no downloads)")
    r.add_argument("--ssh-user", default="snn-admin")
    r.add_argument("--ssh-key", help="private key registered on the router (omit = no SSH)")
    r.add_argument("--ssh-bad-key", help="private key NOT on the router (omit = no rejected logins)")
    r.add_argument("--rate", action="append", default=[], metavar="ACTION=SECONDS")
    r.add_argument("--duration", type=float, default=float("inf"), help="seconds (default: until Ctrl-C)")
    r.add_argument("--seed", type=int, help="fixed seed for a reproducible plan")
    r.add_argument("--log", help="CSV of performed actions")
    r.add_argument("--dry-run", action="store_true", help="print the plan, send nothing")
    r.add_argument("-v", "--verbose", action="store_true")
    s = sub.add_parser("serve", help="file server with sample files (PC1)")
    s.add_argument("--dir", default="lab/files")
    s.add_argument("--port", type=int, default=8080)
    args = ap.parse_args()
    if args.cmd == "run" and args.dry_run and args.duration == float("inf"):
        args.duration = 3600
    (run if args.cmd == "run" else serve)(args)


if __name__ == "__main__":
    main()
