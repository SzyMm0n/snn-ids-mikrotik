#!/usr/bin/env python3
"""Timekeeper's helper for the attack log.

Run it on the SAME laptop as snn_logger.py, so both use one clock.
Type commands and press Enter:

    start scan nmap -T4 1000 ports      begin a window (type + notes)
    stop                                end the current window and save it
    ignore router hung                  begin an 'ignore' window
    show                                print the windows saved so far
    quit                                exit (an open window is saved first)

Types: scan, bruteforce, flood, ignore.
Rows are saved as: start_iso,end_iso,type,notes
"""

from __future__ import annotations

import argparse
import csv
from datetime import datetime
from pathlib import Path

TYPES = {"scan", "bruteforce", "flood", "ignore"}


def now() -> str:
    # Local time with UTC offset, to the second, from this laptop's clock.
    return datetime.now().astimezone().isoformat(timespec="seconds")


def main() -> None:
    p = argparse.ArgumentParser(description="Attack log helper")
    p.add_argument("--session", required=True, help="e.g. 2026-12-15_s1")
    p.add_argument("--out-dir", default="data/attacks")
    args = p.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{args.session}_attacks.csv"
    new_file = not path.exists()
    f = path.open("a", newline="", encoding="utf-8")
    w = csv.writer(f)
    if new_file:
        w.writerow(["start_iso", "end_iso", "type", "notes"])
        f.flush()

    open_window: tuple[str, str, str] | None = None   # (start, type, notes)
    saved: list[list[str]] = []
    print(f"Writing to {path}. Commands: start <type> [notes] | ignore [notes] | stop | show | quit")

    def close_window() -> None:
        nonlocal open_window
        if open_window is None:
            print("  no open window")
            return
        start, typ, notes = open_window
        row = [start, now(), typ, notes]
        w.writerow(row)
        f.flush()
        saved.append(row)
        print(f"  saved: {row}")
        open_window = None

    while True:
        try:
            line = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            line = "quit"
        if not line:
            continue
        cmd, _, rest = line.partition(" ")
        cmd = cmd.lower()

        if cmd in ("start", "ignore"):
            if open_window is not None:
                print("  a window is still open - type 'stop' first")
                continue
            if cmd == "ignore":
                typ, notes = "ignore", rest
            else:
                typ, _, notes = rest.partition(" ")
                typ = typ.lower()
                if typ not in TYPES:
                    print(f"  type must be one of {sorted(TYPES)}")
                    continue
            open_window = (now(), typ, notes.strip())
            print(f"  START {typ} at {open_window[0]}")
        elif cmd == "stop":
            close_window()
        elif cmd == "show":
            for r in saved:
                print("  ", r)
            if open_window:
                print("   open:", open_window)
        elif cmd == "quit":
            if open_window is not None:
                close_window()
            break
        else:
            print("  unknown command")

    f.close()


if __name__ == "__main__":
    main()
