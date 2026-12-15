"""Check router output against intsim, and turn benchmark log lines into ms per step.

    # replay: router log vs intsim on the same CSV (bit-exact check, brief §7.2)
    python -m snn_ids.router_tools replay-check models/m.int.json data/test/s.csv --log log.txt
    python -m snn_ids.router_tools replay-check models/m.int.json data/test/s.csv --host 10.0.0.1

    # benchmark: parse the snn-bench lines written by $snnBench
    python -m snn_ids.router_tools bench --log log.txt      (or --host ...)

Runs on PC4 in the lab with only `pip install librouteros pyyaml` (no pandas / torch):
    PYTHONPATH=src python -m snn_ids.router_tools bench --host 192.168.88.1

A log file can be produced on the router with  /log print file=snnlog  (download snnlog.txt)
or by copying the terminal output of  /log print where message~"snn-"
"""
from __future__ import annotations

import argparse
import csv
import getpass
import json
import os
import re
import sys
from pathlib import Path

from .config import load_config
from .intsim import IntSNN, StepResult

REPLAY_RE = re.compile(r"snn-replay i=(\d+) h=(\d+) o=(\d+) a=(\d+) vo=([\d,]+) vh=([\d,]+)")
BENCH_RE = re.compile(r"snn-bench (core|read) (begin|end)(?: n=(\d+))? t=(\d+):(\d+):(\d+)")


def _router_lines(host: str, user: str, cfg: dict) -> list[str]:
    import librouteros
    pw = os.environ.get("SNN_PASSWORD") or getpass.getpass("router password: ")
    api = librouteros.connect(host=host, username=user, password=pw, port=cfg["logger"]["api_port"])
    return [e.get("message", "") for e in api.path("log")]


def replay_check(model: dict, rows: list[list[int]], lines: list[str]) -> list[str]:
    """Return a list of mismatch descriptions (empty = bit-exact match)."""
    got = {}
    for ln in lines:
        m = REPLAY_RE.search(ln)
        if m:
            got[int(m.group(1))] = m.groups()[1:]
    sim = IntSNN(model)
    errors = []
    if not got:
        return ["no snn-replay lines found in the log"]
    for i, raw in enumerate(rows[: max(got) + 1]):
        r = sim.step(raw)
        exp = (str(StepResult.mask(r.hidden_spikes)), str(StepResult.mask(r.out_spikes)),
               str(StepResult.mask(r.alerts)), ",".join(map(str, r.v_out)),
               ",".join(map(str, r.v_hidden)))
        if i not in got:
            errors.append(f"step {i}: missing in router log")
        elif tuple(got[i]) != exp:
            errors.append(f"step {i}: router h,o,a,vo,vh={got[i]} intsim={exp}")
    return errors


def bench(lines: list[str]) -> dict[str, float]:
    """ms per step from 'snn-bench <what> begin n=N t=hh:mm:ss' / '... end t=...'.
    Clock resolution is 1 s, so use enough steps (config routeros.bench_steps)."""
    begin, out = {}, {}
    for ln in lines:
        m = BENCH_RE.search(ln)
        if not m:
            continue
        what, edge, n, h, mi, s = m.groups()
        t = int(h) * 3600 + int(mi) * 60 + int(s)
        if edge == "begin":
            begin[what] = (t, int(n))
        elif what in begin:
            t0, n0 = begin[what]
            out[what] = (t - t0) % 86400 * 1000 / n0
    return out


def main() -> None:
    cfg = load_config()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    rc = sub.add_parser("replay-check")
    rc.add_argument("model", type=Path)
    rc.add_argument("csv", type=Path)
    bc = sub.add_parser("bench")
    for p in (rc, bc):
        g = p.add_mutually_exclusive_group(required=True)
        g.add_argument("--log", type=Path)
        g.add_argument("--host")
        p.add_argument("--user", default=cfg["logger"]["user"])
    args = ap.parse_args()
    lines = args.log.read_text().splitlines() if args.log else _router_lines(args.host, args.user, cfg)
    if args.cmd == "replay-check":
        model = json.loads(args.model.read_text())
        with open(args.csv, newline="") as f:
            rows = [[int(r[c]) for c in model["features"]] for r in csv.DictReader(f)]
        errs = replay_check(model, rows, lines)
        if errs:
            print(f"MISMATCH ({len(errs)} steps):", *errs[:20], sep="\n")
            sys.exit(1)
        n = sum(1 for ln in lines if REPLAY_RE.search(ln))
        print(f"OK: router output matches intsim bit for bit on {n} steps")
    else:
        res = bench(lines)
        if not res:
            sys.exit("no complete snn-bench lines found")
        for k, v in res.items():
            print(f"{k}: {v:.1f} ms/step (1 s clock resolution)")
        if "core" in res and "read" in res:
            tot = res["core"] + res["read"]
            budget = cfg["sampling"]["interval_s"] * 1000
            print(f"total: {tot:.1f} ms/step of a {budget:.0f} ms interval (target < 300 ms)")


if __name__ == "__main__":
    main()
