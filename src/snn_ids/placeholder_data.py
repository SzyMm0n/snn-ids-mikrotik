"""PLACEHOLDER DATA — fake traffic so the pipeline runs end-to-end before real lab data
exists. Written under data/placeholder/ (never under data/raw or data/test) and every
report built from it is stamped PLACEHOLDER. Never use these numbers in a result.

The shapes are guesses: Poisson background traffic plus bursts that roughly resemble an
nmap SYN scan, an SSH password guesser and ICMP/UDP/SYN floods, as seen from the counters.

    python -m snn_ids.placeholder_data
"""
from __future__ import annotations

import csv
import shutil
from datetime import datetime, timezone

import numpy as np

from .config import data_dirs, load_config
from .features import feature_order

PLACEHOLDER_NOTE = "PLACEHOLDER synthetic data - not a real measurement"


def _normal(rng: np.random.Generator, n: int, order: list[str]) -> np.ndarray:
    """Background traffic of a small lab LAN talking to its router."""
    t = np.arange(n)
    activity = 1.0 + 0.5 * np.sin(2 * np.pi * t / rng.integers(600, 1500)) \
        + 0.2 * rng.standard_normal(n).cumsum() / np.sqrt(n)
    activity = np.clip(activity, 0.3, 2.5)
    rates = {"syn_new": 1.5, "ssh_new": 0.01, "winbox_new": 0.01, "icmp": 0.8, "udp": 6.0,
             "invalid": 0.15, "psd": 0.0, "ssh_fail": 0.002}
    X = np.zeros((n, len(order)), dtype=np.int64)
    for i, f in enumerate(order):
        if f == "conntrack":
            continue
        X[:, i] = rng.poisson(rates[f] * activity)
    # legitimate bursts: someone opens WinBox / logs in over SSH / a DNS storm
    for _ in range(rng.integers(2, 6)):
        s = rng.integers(0, n - 10)
        kind = rng.choice(["winbox", "ssh", "dns"])
        if kind == "winbox":
            X[s:s + 3, order.index("winbox_new")] += rng.integers(1, 4)
        elif kind == "ssh":
            X[s, order.index("ssh_new")] += 1
            if rng.random() < 0.3:  # mistyped password
                X[s, order.index("ssh_fail")] += 1
        else:
            X[s:s + 5, order.index("udp")] += rng.poisson(40, 5)
    # conntrack is a level: slowly wandering around ~40 entries + new connections
    base = 40 + np.cumsum(rng.integers(-1, 2, n))
    base = np.clip(base, 15, 90)
    X[:, order.index("conntrack")] = base + X[:, order.index("syn_new")] * 2
    return X


def _attack(rng: np.random.Generator, kind: str, n: int, order: list[str]) -> np.ndarray:
    """Excess counts an attack adds on top of normal traffic, for `n` steps."""
    E = np.zeros((n, len(order)), dtype=np.int64)
    c = {f: order.index(f) for f in order}
    if kind == "scan":
        rate = rng.choice([8, 40, 300, 1500])                  # slow .. aggressive scan
        syn = rng.poisson(rate, n)
        E[:, c["syn_new"]] = syn
        E[:, c["psd"]] = rng.poisson(np.maximum(syn / 25, 0.3))
        E[:, c["invalid"]] = rng.poisson(syn / 40)
        E[:, c["icmp"]] = rng.poisson(1 + syn / 200)
        E[:, c["conntrack"]] = np.minimum(np.cumsum(syn) // 4, 4000)
    elif kind == "bruteforce":
        rate = rng.uniform(1.5, 12)
        ssh = rng.poisson(rate, n)
        E[:, c["ssh_new"]] = ssh
        E[:, c["syn_new"]] = ssh
        E[:, c["ssh_fail"]] = rng.binomial(ssh, 0.9)
        E[:, c["conntrack"]] = ssh * 3
    elif kind == "flood":
        proto = rng.choice(["icmp", "udp", "syn"])
        rate = rng.choice([400, 2000, 15000])
        pk = rng.poisson(rate, n)
        if proto == "icmp":
            E[:, c["icmp"]] = pk
        elif proto == "udp":
            E[:, c["udp"]] = pk
            E[:, c["icmp"]] = rng.poisson(pk / 50)               # port unreachable replies
        else:
            E[:, c["syn_new"]] = pk
            E[:, c["invalid"]] = rng.poisson(pk / 20)
            E[:, c["conntrack"]] = np.minimum(np.cumsum(pk) // 2, 30000)
    else:
        raise ValueError(kind)
    return E


def make_session(rng: np.random.Generator, cfg: dict, start_ms: int):
    p = cfg["placeholder"]
    order = feature_order(cfg)
    n = p["session_steps"]
    X = _normal(rng, n, order)
    interval_ms = int(cfg["sampling"]["interval_s"] * 1000)
    ts = start_ms + interval_ms * np.arange(1, n + 1)
    attacks = []
    n_att = rng.integers(p["attacks_per_session"][0], p["attacks_per_session"][1] + 1)
    free = np.arange(60, n - 150, 150)          # non-overlapping slots for attacks
    slots = np.sort(rng.choice(free, size=min(n_att, len(free)), replace=False))
    for s in slots:
        kind = rng.choice(["scan", "bruteforce", "flood"])
        length = int(rng.integers(p["attack_steps"][0], p["attack_steps"][1] + 1))
        X[s:s + length] += _attack(rng, kind, length, order)
        # attack log as a student would write it: window of the affected steps, +-1 step error
        jitter = rng.integers(-1, 2, 2) * interval_ms
        start = ts[s] - interval_ms + jitter[0]
        end = ts[s + length - 1] + jitter[1]
        attacks.append((start, end, kind))
    return ts, X, attacks


def _iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat(timespec="milliseconds")


def write_session(dirs, split: str, name: str, ts, X, attacks, order) -> None:
    raw_dir = dirs["raw"] if split == "train" else dirs["test"]
    raw_dir.mkdir(parents=True, exist_ok=True)
    dirs["attacks"].mkdir(parents=True, exist_ok=True)
    with open(raw_dir / f"{name}.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ts_unix_ms", *order])
        for t, row in zip(ts, X):
            w.writerow([int(t), *map(int, row)])
    with open(dirs["attacks"] / f"{name}.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["start_iso", "end_iso", "type", "notes"])
        for s, e, k in attacks:
            w.writerow([_iso(s), _iso(e), k, PLACEHOLDER_NOTE])


def generate(cfg: dict) -> None:
    dirs = data_dirs(cfg, placeholder=True)
    if dirs["root"].exists():
        shutil.rmtree(dirs["root"])
    dirs["root"].mkdir(parents=True)
    (dirs["root"] / "README.txt").write_text(PLACEHOLDER_NOTE + "\n")
    rng = np.random.default_rng(cfg["placeholder"]["seed"])
    order = feature_order(cfg)
    start = int(datetime(2026, 1, 5, 10, tzinfo=timezone.utc).timestamp() * 1000)
    p = cfg["placeholder"]
    for split, count in (("train", p["train_sessions"]), ("test", p["test_sessions"])):
        for i in range(count):
            ts, X, attacks = make_session(rng, cfg, start)
            write_session(dirs, split, f"placeholder_{split}_{i:02d}", ts, X, attacks, order)
            start += 86_400_000
    print(f"placeholder data written to {dirs['root']}  ({PLACEHOLDER_NOTE})")


if __name__ == "__main__":
    generate(load_config())
