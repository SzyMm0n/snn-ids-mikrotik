#!/usr/bin/env python3
"""SNN IDS data logger.

Reads the router's "snn-*" firewall counters once per interval through the
RouterOS API, counts failed SSH logins from the router's remote syslog, and
writes one CSV row per step with how much each counter grew.

Output columns (same order as the data contract in CLAUDE.md):
    ts_unix_ms,syn_new,ssh_new,winbox_new,icmp,udp,invalid,psd,conntrack,ssh_fail

Usage:
    pip install librouteros
    python snn_logger.py --host 192.168.88.1 --user snn-logger --session 2026-12-15_s1

The password is asked for interactively (or taken from the SNN_PASSWORD
environment variable). Stop with Ctrl-C; every row is already on disk.

The router must have counters.rsc imported, with its syslog target set to
this laptop's IP. The logger listens for syslog on UDP --syslog-port.
"""

from __future__ import annotations

import argparse
import csv
import getpass
import logging
import os
import re
import signal
import socket
import sys
import threading
import time
from pathlib import Path

try:
    from librouteros import connect
    from librouteros.exceptions import LibRouterosError
except ImportError:  # pragma: no cover
    sys.exit("librouteros is missing: pip install librouteros")

# Firewall rule comment -> CSV column. Order here is the CSV order.
COUNTER_RULES = {
    "snn-syn_new": "syn_new",
    "snn-ssh_new": "ssh_new",
    "snn-winbox_new": "winbox_new",
    "snn-icmp": "icmp",
    "snn-udp": "udp",
    "snn-invalid": "invalid",
    "snn-psd": "psd",
}
COLUMNS = ["ts_unix_ms", *COUNTER_RULES.values(), "conntrack", "ssh_fail"]

# RouterOS 7 logs e.g. "login failure for user admin from 10.0.0.5 via ssh".
# Verify the exact text on CHR and adjust if needed.
SSH_FAIL_RE = re.compile(r"login failure.*via ssh", re.IGNORECASE)

log = logging.getLogger("snn_logger")


class SyslogCounter(threading.Thread):
    """Listens for remote syslog from the router and counts failed SSH logins.

    Every received line is also appended to a raw syslog file, which is
    useful for checking the data later.
    """

    def __init__(self, port: int, raw_path: Path):
        super().__init__(daemon=True)
        self._lock = threading.Lock()
        self._count = 0
        self._stop = threading.Event()
        self._raw = raw_path.open("a", encoding="utf-8")
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("0.0.0.0", port))
        self._sock.settimeout(0.5)

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            line = data.decode("utf-8", errors="replace").strip()
            self._raw.write(f"{int(time.time() * 1000)}\t{addr[0]}\t{line}\n")
            self._raw.flush()
            if SSH_FAIL_RE.search(line):
                with self._lock:
                    self._count += 1

    def take(self) -> int:
        """Return failed logins since the last call and reset the count."""
        with self._lock:
            n, self._count = self._count, 0
        return n

    def stop(self) -> None:
        self._stop.set()
        self._sock.close()
        self._raw.close()


class Router:
    """Thin wrapper around the RouterOS API with reconnects."""

    def __init__(self, host: str, user: str, password: str, port: int):
        self.host, self.user, self.password, self.port = host, user, password, port
        self.api = None
        self._warned_conntrack = False

    def connect(self) -> None:
        self.api = connect(host=self.host, username=self.user,
                           password=self.password, port=self.port, timeout=5)
        log.info("connected to %s:%s", self.host, self.port)

    def read(self) -> dict[str, int | None]:
        """Read cumulative counters and the current conntrack level."""
        values: dict[str, int | None] = {}
        for rule in self.api.path("ip", "firewall", "filter"):
            col = COUNTER_RULES.get(rule.get("comment", ""))
            if col is not None:
                if "packets" not in rule:
                    raise RuntimeError("API did not return 'packets' for firewall rules")
                values[col] = int(rule["packets"])
        missing = [c for c in COUNTER_RULES.values() if c not in values]
        if missing:
            raise RuntimeError(f"missing snn rules on router: {missing} (import counters.rsc)")

        values["conntrack"] = None
        try:
            tracking = tuple(self.api.path("ip", "firewall", "connection", "tracking"))
            if tracking and "total-entries" in tracking[0]:
                values["conntrack"] = int(tracking[0]["total-entries"])
        except LibRouterosError:
            pass
        if values["conntrack"] is None and not self._warned_conntrack:
            log.warning("could not read conntrack total-entries; column will be empty. "
                        "Check the property name on CHR.")
            self._warned_conntrack = True
        return values

    def close(self) -> None:
        if self.api is not None:
            try:
                self.api.close()
            except Exception:
                pass
            self.api = None


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="SNN IDS data logger")
    p.add_argument("--host", required=True, help="router IP")
    p.add_argument("--user", default="snn-logger")
    p.add_argument("--port", type=int, default=8728, help="RouterOS API port")
    p.add_argument("--interval", type=float, default=2.0,
                   help="seconds per step; must equal sampling.interval_s in config.yaml "
                        "(the model step and the router scheduler interval)")
    p.add_argument("--session", required=True, help="e.g. 2026-12-15_s1")
    p.add_argument("--out-dir", default="data/raw")
    p.add_argument("--syslog-port", type=int, default=5514)
    p.add_argument("--no-syslog", action="store_true",
                   help="do not listen for syslog (ssh_fail will be 0)")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / f"{args.session}_counters.csv"
    events_path = out_dir / f"{args.session}_logger_events.log"
    syslog_path = out_dir / f"{args.session}_syslog_raw.log"

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[logging.StreamHandler(), logging.FileHandler(events_path, encoding="utf-8")],
    )

    password = os.environ.get("SNN_PASSWORD") or getpass.getpass(f"Password for {args.user}: ")
    router = Router(args.host, args.user, password, args.port)
    router.connect()

    syslog = None
    if not args.no_syslog:
        syslog = SyslogCounter(args.syslog_port, syslog_path)
        syslog.start()
        log.info("listening for syslog on UDP %d", args.syslog_port)

    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())

    new_file = not csv_path.exists()
    f = csv_path.open("a", newline="", encoding="utf-8")
    writer = csv.writer(f)
    if new_file:
        writer.writerow(COLUMNS)
        f.flush()

    prev = router.read()          # baseline, no row written
    if syslog:
        syslog.take()             # drop anything received before the baseline
    rows = 0
    next_t = time.monotonic() + args.interval
    log.info("logging to %s every %.1f s (Ctrl-C to stop)", csv_path, args.interval)

    while not stop.is_set():
        delay = next_t - time.monotonic()
        if delay > 0:
            stop.wait(delay)
            if stop.is_set():
                break
        else:
            missed = int(-delay // args.interval)
            if missed:
                log.warning("running late: skipped %d step(s)", missed)
                next_t += missed * args.interval
        next_t += args.interval

        ts_ms = int(time.time() * 1000)
        try:
            cur = router.read()
        except (LibRouterosError, OSError, RuntimeError) as e:
            log.error("read failed at %d: %s - reconnecting", ts_ms, e)
            router.close()
            while not stop.is_set():
                try:
                    router.connect()
                    prev = router.read()   # new baseline after a gap
                    log.warning("reconnected; gap in data starts at %d", ts_ms)
                    break
                except Exception as e2:  # keep trying until stopped
                    log.error("reconnect failed: %s", e2)
                    stop.wait(2)
            continue

        row = [ts_ms]
        for col in COUNTER_RULES.values():
            d = cur[col] - prev[col]
            if d < 0:   # counters were reset (rules re-imported, reboot)
                log.warning("counter %s went backwards at %d; delta set to 0", col, ts_ms)
                d = 0
            row.append(d)
        row.append("" if cur["conntrack"] is None else cur["conntrack"])
        row.append(syslog.take() if syslog else 0)

        writer.writerow(row)
        f.flush()
        prev = cur
        rows += 1
        if rows % 10 == 0:
            print(f"{time.strftime('%H:%M:%S')}  rows={rows}  last={row[1:]}", flush=True)

    f.close()
    if syslog:
        syslog.stop()
    router.close()
    log.info("stopped after %d rows: %s", rows, csv_path)


if __name__ == "__main__":
    main()
