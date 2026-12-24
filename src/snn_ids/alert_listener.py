"""Listener in the snn-logger container (service snn-alerts): listens for the router's remote-syslog messages and shows every
`snn-alert` line on the console and as a desktop notification (notify-send, if present).
No internet needed: the router sends to this machine inside VLAN 88.

    python -m snn_ids.alert_listener [--port 5515]

The port must match config.yaml routeros.syslog.alert_port (an unprivileged port, so no root).
"""
from __future__ import annotations

import argparse
import shutil
import socket
import subprocess
import time

from .config import load_config

PREFIXES = ("snn-alert", "snn-block")


def parse(datagram: bytes) -> str | None:
    """Return the snn-* part of a syslog line, or None if it is not one of ours."""
    text = datagram.decode("utf-8", errors="replace")
    for p in PREFIXES:
        i = text.find(p)
        if i >= 0:
            return text[i:].strip()
    return None


def notify(msg: str) -> None:
    if shutil.which("notify-send"):
        subprocess.run(["notify-send", "-u", "critical", "SNN-IDS", msg], check=False)


def main() -> None:
    cfg = load_config()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=cfg["routeros"]["syslog"]["alert_port"])
    args = ap.parse_args()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.bind, args.port))
    print(f"listening for snn-alert syslog on udp/{args.port}  (Ctrl-C to stop)")
    try:
        while True:
            data, (src, _) = sock.recvfrom(4096)
            msg = parse(data)
            if msg:
                print(f"{time.strftime('%H:%M:%S')} [{src}] {msg}", flush=True)
                if msg.startswith("snn-alert type="):
                    notify(msg)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
