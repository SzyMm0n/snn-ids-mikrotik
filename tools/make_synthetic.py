#!/usr/bin/env python3
"""SYNTHETIC sessions built from one or more REAL labelled lab sessions.

Output has the same format as the lab (data contract in CLAUDE.md), so labels.py,
train.py and augment.py read it like any recorded session:
    <out>/raw/syn_NNN_counters.csv      ts_unix_ms + 9 features, one row per 2 s
    <out>/attacks/syn_NNN_attacks.csv   start_iso,end_iso,type,notes

How a session is built (every number below is a CLI flag):
  * normal background: block bootstrap (20-step blocks) of the real NORMAL rows,
  * 2-5 attacks per session, at least 3 min apart, none in the first 10 min:
      - bruteforce: a random sub-window (30-100 %) of a real brute-force window,
        its excess over normal scaled x0.25-4 (log-uniform) and time-stretched x0.3-1.5,
      - fast scan: the real scan burst scaled x0.1-1.5, spread over 1-3 steps,
      - slow scan: the real scan burst scaled x0.1-1.0, spread over 15-90 steps;
        psd only counts while a step has >= PSD_MIN_SYN SYNs (RouterOS psd needs a rate),
  * 0-3 "hard negatives" per session: one mistyped SSH password (labelled normal),
  * +-1 noise only on config.yaml augment.noise_features (udp, conntrack: rarely 0). Sparse
    features (syn_new, ssh_new, winbox_new, icmp, invalid, psd, ssh_fail) stay exactly as
    composed: noise on values that are mostly 0 would only push them up and add fake scans
    or login failures.
  * psd threshold of slow scans: config.yaml synthetic.psd_min_syn.

Input files whose name starts with data.synthetic_prefix (syn_) are skipped, so synthetic
data is never built from synthetic data.

NOT generated: floods (no real flood recorded yet). Use only for TRAINING; never put
synthetic files in data/test.

    python tools/make_synthetic.py --real-raw data/raw --real-attacks data/attacks \
        --out data/synthetic --sessions 24 --steps 1800 --seed 1
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from snn_ids.labels import NORMAL, attack_events, load_session  # noqa: E402


def parse() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--config", default=str(ROOT / "config.yaml"))
    p.add_argument("--real-raw", required=True)
    p.add_argument("--real-attacks", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--sessions", type=int, default=24)
    p.add_argument("--steps", type=int, default=1800, help="steps per session (1800 = 1 h)")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--block", type=int, default=20)
    p.add_argument("--attacks", type=int, nargs=2, default=[2, 5])
    p.add_argument("--first-attack-step", type=int, default=300)
    p.add_argument("--gap-steps", type=int, nargs=2, default=[90, 360])
    p.add_argument("--bf-scale", type=float, nargs=2, default=[0.25, 4.0])
    p.add_argument("--bf-stretch", type=float, nargs=2, default=[0.3, 1.5])
    p.add_argument("--bf-subwindow", type=float, nargs=2, default=[0.3, 1.0])
    p.add_argument("--scan-fast-scale", type=float, nargs=2, default=[0.1, 1.5])
    p.add_argument("--scan-slow-scale", type=float, nargs=2, default=[0.1, 1.0])
    p.add_argument("--scan-slow-steps", type=int, nargs=2, default=[15, 90])
    p.add_argument("--p-bruteforce", type=float, default=0.55)
    p.add_argument("--p-slow-scan", type=float, default=0.4, help="share of scans that are slow")
    p.add_argument("--hard-negatives", type=int, nargs=2, default=[0, 3])
    p.add_argument("--start", default="2026-12-01T08:00:00+00:00")
    return p.parse_args()


def logu(rng, lo, hi):
    return float(np.exp(rng.uniform(np.log(lo), np.log(hi))))


def stretch(ex: np.ndarray, factor: float) -> np.ndarray:
    n = max(1, int(round(len(ex) * factor)))
    src = np.linspace(0, len(ex) - 1, n)
    lo = np.floor(src).astype(int)
    hi = np.minimum(lo + 1, len(ex) - 1)
    w = (src - lo)[:, None]
    return ex[lo] * (1 - w) + ex[hi] * w


def spread(total: np.ndarray, k: int, rng) -> np.ndarray:
    """Distribute integer totals per feature over k steps (sum is kept)."""
    out = np.zeros((k, len(total)))
    for j, t in enumerate(np.rint(total).astype(int)):
        if t > 0:
            out[:, j] = rng.multinomial(t, rng.dirichlet(np.full(k, 2.0)))
    return out


def main() -> None:
    a = parse()
    cfg = yaml.safe_load(open(a.config))
    order = cfg["features"]["order"]
    fi = {f: i for i, f in enumerate(order)}
    step_ms = int(cfg["sampling"]["interval_s"] * 1000)
    rng = np.random.default_rng(a.seed)

    busy = cfg["augment"]["noise_features"]          # +-1 noise only here
    psd_min_syn = int(cfg["synthetic"]["psd_min_syn"])
    prefix = cfg["data"]["synthetic_prefix"]
    raw_csvs = sorted(Path(a.real_raw).glob("*.csv"))
    skipped = [p.name for p in raw_csvs if p.name.startswith(prefix)]
    if skipped:
        print(f"skipping {len(skipped)} synthetic input file(s) ({prefix}*)")
    real = [load_session(cfg, p, Path(a.real_attacks)) for p in raw_csvs
            if not p.name.startswith(prefix)]
    if not real:
        raise SystemExit("no real sessions found")

    # normal blocks and baseline
    blocks, normal_rows = [], []
    for s in real:
        ok = s.labels == NORMAL
        normal_rows.append(s.raw[ok])
        i = 0
        while i + a.block <= len(s):
            if ok[i:i + a.block].all():
                blocks.append(s.raw[i:i + a.block]); i += a.block
            else:
                i += 1
    base = np.median(np.concatenate(normal_rows), axis=0)
    if not blocks:
        raise SystemExit("no all-normal stretches of length --block")

    templates = {"bruteforce": [], "scan": []}
    for s in real:
        for lo, hi, kind in attack_events(s.labels):
            if kind in templates:
                templates[kind].append({"ex": np.clip(s.raw[lo:hi + 1] - base, 0, None),
                                        "src": f"{s.name}[{lo}:{hi}]"})
    if not templates["bruteforce"] or not templates["scan"]:
        raise SystemExit(f"need at least one real bruteforce and one scan window: "
                         f"{ {k: len(v) for k, v in templates.items()} }")

    out = Path(a.out)
    (out / "raw").mkdir(parents=True, exist_ok=True)
    (out / "attacks").mkdir(parents=True, exist_ok=True)
    t0 = datetime.fromisoformat(a.start)
    manifest = {"generator": "tools/make_synthetic.py", "args": vars(a),
                "real_sessions": [s.name for s in real], "normal_blocks": len(blocks),
                "templates": {k: [t["src"] for t in v] for k, v in templates.items()},
                "sessions": []}
    L = a.steps

    for n in range(a.sessions):
        name = f"syn_{n:03d}"
        X = np.concatenate([blocks[i] for i in rng.integers(0, len(blocks), -(-L // a.block))])[:L]
        X = X.astype(np.float64)
        start = t0 + timedelta(days=n)
        ts = np.array([int(start.timestamp() * 1000) + (i + 1) * step_ms for i in range(L)])
        events, prov = [], []

        t = a.first_attack_step + int(rng.integers(0, 150))
        want = int(rng.integers(a.attacks[0], a.attacks[1] + 1))
        while len(events) < want and t < L - 20:
            if rng.random() < a.p_bruteforce:
                tp = templates["bruteforce"][rng.integers(len(templates["bruteforce"]))]
                ex = tp["ex"]
                frac = rng.uniform(*a.bf_subwindow)
                k = max(5, int(len(ex) * frac)); o = int(rng.integers(0, len(ex) - k + 1))
                sc, st = logu(rng, *a.bf_scale), rng.uniform(*a.bf_stretch)
                add = stretch(ex[o:o + k], st) * sc
                kind, note = "bruteforce", f"synthetic: {tp['src']} sub {o}+{k}, x{sc:.2f}, stretch {st:.2f}"
            else:
                tp = templates["scan"][rng.integers(len(templates["scan"]))]
                total = tp["ex"].sum(axis=0)
                slow = rng.random() < a.p_slow_scan
                if slow:
                    sc = rng.uniform(*a.scan_slow_scale); k = int(rng.integers(a.scan_slow_steps[0], a.scan_slow_steps[1] + 1))
                else:
                    sc = rng.uniform(*a.scan_fast_scale); k = int(rng.integers(1, 4))
                tot = total * sc
                for f in ("ssh_new", "winbox_new"):          # a scan touches 22/8291 at most a few times
                    tot[fi[f]] = min(total[fi[f]], max(1, round(total[fi[f]] * sc)))
                tot[fi["psd"]] = 0
                add = spread(tot, k, rng)
                syn = add[:, fi["syn_new"]]
                add[:, fi["psd"]] = np.where(syn >= psd_min_syn, np.maximum(syn - (psd_min_syn - 1), 0), 0)
                add[:, fi["conntrack"]] = np.rint(0.008 * syn)
                kind = "scan"
                note = f"synthetic: {'slow' if slow else 'fast'} scan from {tp['src']}, x{sc:.2f}, {k} steps"
            if t + len(add) >= L - 5:
                break
            X[t:t + len(add)] += add
            events.append((t, t + len(add) - 1, kind, note))
            prov.append({"type": kind, "first": t, "last": t + len(add) - 1, "note": note})
            t += len(add) + int(rng.integers(a.gap_steps[0], a.gap_steps[1] + 1))

        # hard negatives: one mistyped SSH password, far from attacks
        near = np.zeros(L, bool)
        for lo, hi, _, _ in events:
            near[max(0, lo - 30):hi + 31] = True
        free = np.flatnonzero(~near[:-2])
        for _ in range(int(rng.integers(a.hard_negatives[0], a.hard_negatives[1] + 1))):
            if not len(free):
                break
            j = int(rng.choice(free))
            X[j, fi["syn_new"]] += 1; X[j, fi["ssh_new"]] += 1
            X[j + int(rng.integers(0, 2)), fi["ssh_fail"]] += 1
            prov.append({"type": "hard_negative", "step": j})

        noise = rng.integers(-1, 2, X.shape)
        mask = np.zeros(len(order), bool); mask[[fi[f] for f in busy]] = True
        X = np.where(mask, X + noise, X)
        X = np.clip(np.rint(X), 0, None).astype(np.int64)

        with open(out / "raw" / f"{name}_counters.csv", "w", newline="") as f:
            w = csv.writer(f); w.writerow(["ts_unix_ms", *order])
            for i in range(L):
                w.writerow([ts[i], *X[i].tolist()])
        iso = lambda ms: datetime.fromtimestamp(ms / 1000, timezone.utc).isoformat(timespec="milliseconds")
        with open(out / "attacks" / f"{name}_attacks.csv", "w", newline="") as f:
            w = csv.writer(f); w.writerow(["start_iso", "end_iso", "type", "notes"])
            for lo, hi, kind, note in events:
                w.writerow([iso(ts[lo] - step_ms + 500), iso(ts[hi] - 500), kind, note])
        manifest["sessions"].append({"name": name, "steps": L, "events": prov})

    (out / "manifest.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=False))
    print(f"{a.sessions} synthetic sessions x {L} steps -> {out}  (SYNTHETIC, training only)")


if __name__ == "__main__":
    main()
