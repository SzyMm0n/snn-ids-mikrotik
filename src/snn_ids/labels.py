"""Attack log -> per-step labels.

A logger row at time ts holds the deltas accumulated over (ts - interval, ts]. A step gets
an attack label when that interval overlaps an attack window from the hand-written log.
`margin_steps` steps just outside each window are labelled `ignore` (excluded from training
and metrics) because start/end times written by hand are imprecise. Windows of type `ignore`
(attack_log.py: "router hung", "someone unplugged a cable") are excluded completely.

File names: snn_logger.py writes <session>_counters.csv and attack_log.py writes
<session>_attacks.csv; plain <session>.csv in both folders works too.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import numpy as np
import pandas as pd

from .features import feature_order

ATTACK_TYPES = ("scan", "bruteforce", "flood")
IGNORE = "ignore"
LOG_TYPES = (*ATTACK_TYPES, IGNORE)          # types allowed in an attack log
NORMAL = "normal"


@dataclass
class Session:
    name: str
    ts_ms: np.ndarray            # (N,) int64
    raw: np.ndarray              # (N, F) int64 raw deltas (levels for conntrack)
    labels: np.ndarray           # (N,) str: normal / scan / bruteforce / flood / ignore
    provenance: list = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.ts_ms)


def read_raw_csv(path: Path, cfg: dict) -> pd.DataFrame:
    df = pd.read_csv(path)
    expected = ["ts_unix_ms", *feature_order(cfg)]
    if list(df.columns) != expected:
        raise ValueError(f"{path}: columns {list(df.columns)} != contract {expected}")
    empty = [c for c in expected if df[c].isna().any()]
    if empty:
        raise ValueError(f"{path}: empty values in {empty} (snn_logger.py could not read them; "
                         "for conntrack check routeros.conntrack_property in config.yaml)")
    if len(df) > 2:
        step = float(np.median(np.diff(df["ts_unix_ms"].to_numpy()))) / 1000
        want = float(cfg["sampling"]["interval_s"])
        if abs(step - want) > 0.25 * want:
            raise ValueError(f"{path}: rows are {step:.2f} s apart but the model step "
                             f"(sampling.interval_s) is {want} s - record with --interval {want:g}")
    return df


def session_name(raw_csv: Path) -> str:
    stem = raw_csv.stem
    return stem[: -len("_counters")] if stem.endswith("_counters") else stem


def attack_log_path(attacks_dir: Path, session: str) -> Path:
    for p in (attacks_dir / f"{session}_attacks.csv", attacks_dir / f"{session}.csv"):
        if p.exists():
            return p
    return attacks_dir / f"{session}_attacks.csv"     # missing = no attacks in this session


def read_attack_log(path: Path, tz: str) -> pd.DataFrame:
    """Returns start_ms, end_ms, type. Naive times are interpreted in `tz`."""
    if not path.exists():
        return pd.DataFrame(columns=["start_ms", "end_ms", "type"])
    df = pd.read_csv(path)
    bad = set(df["type"]) - set(LOG_TYPES)
    if bad:
        raise ValueError(f"{path}: unknown attack type(s) {bad}")

    def to_ms(col: pd.Series) -> np.ndarray:
        out = []
        for s in col:
            t = pd.Timestamp(s)
            if t.tzinfo is None:
                t = t.tz_localize(ZoneInfo(tz))
            out.append(int(t.timestamp() * 1000))
        return np.array(out, dtype=np.int64)

    return pd.DataFrame({"start_ms": to_ms(df["start_iso"]), "end_ms": to_ms(df["end_iso"]),
                         "type": df["type"].values})


def label_steps(ts_ms: np.ndarray, attacks: pd.DataFrame, interval_ms: int,
                margin_steps: int) -> np.ndarray:
    labels = np.full(len(ts_ms), NORMAL, dtype=object)
    step_start = ts_ms - interval_ms
    ignore_windows = []
    for a in attacks.itertuples():
        inside = (ts_ms > a.start_ms) & (step_start < a.end_ms)
        if a.type == IGNORE:
            ignore_windows.append(inside)
            continue
        idx = np.flatnonzero(inside)
        if len(idx) == 0:
            continue
        lo, hi = idx[0], idx[-1]
        for j in list(range(max(0, lo - margin_steps), lo)) + \
                list(range(hi + 1, min(len(ts_ms), hi + 1 + margin_steps))):
            if labels[j] == NORMAL:
                labels[j] = IGNORE
        labels[inside] = a.type
    for inside in ignore_windows:          # applied last: overrides everything
        labels[inside] = IGNORE
    return labels


def load_session(cfg: dict, raw_csv: Path, attacks_dir: Path) -> Session:
    df = read_raw_csv(raw_csv, cfg)
    name = session_name(raw_csv)
    attacks = read_attack_log(attack_log_path(attacks_dir, name), cfg["labels"]["attack_log_timezone"])
    ts = df["ts_unix_ms"].to_numpy(np.int64)
    labels = label_steps(ts, attacks, int(cfg["sampling"]["interval_s"] * 1000),
                         int(cfg["labels"]["margin_steps"]))
    raw = df[feature_order(cfg)].to_numpy(np.int64)
    return Session(name, ts, raw, labels, [{"source": str(raw_csv)}])


def load_labeled_sessions(cfg: dict, raw_dir: Path, attacks_dir: Path | None = None) -> list[Session]:
    """All recordings of a directory. One without an attack log is skipped: at home that means
    the log did not arrive, and its attacks would be learned as normal traffic."""
    attacks_dir = attacks_dir or raw_dir.parent / "attacks"
    sessions = []
    for p in sorted(raw_dir.glob("*.csv")):
        if not attack_log_path(attacks_dir, session_name(p)).exists():
            print(f"skipping {p.name}: no attack log (no attacks that day? add a file with only the header)")
            continue
        s = load_session(cfg, p, attacks_dir)
        ignore_after_gaps(s, cfg)
        sessions.append(s)
    return sessions


def ignore_after_gaps(s: Session, cfg: dict) -> int:
    """The first row after a hole in the recording may hold the packets of the whole hole
    (or a fresh counter baseline). Mark it `ignore`; returns the number of holes."""
    limit = cfg["daily"]["gap_steps"] * cfg["sampling"]["interval_s"] * 1000
    after = np.flatnonzero(np.diff(s.ts_ms) > limit) + 1
    s.labels[after] = IGNORE
    return len(after)


def day_of(s: Session, cfg: dict) -> str:
    """Local calendar day (ISO) on which the recording starts."""
    tz = ZoneInfo(cfg["labels"]["attack_log_timezone"])
    return datetime.fromtimestamp(int(s.ts_ms[0]) / 1000, tz).date().isoformat()


def is_test_day(day: str, cfg: dict) -> bool:
    start = cfg["data"].get("test_from")
    return start is not None and day >= str(start)


def is_synthetic(name: str, cfg: dict) -> bool:
    """Session made by tools/make_synthetic.py (file names start with syn_)."""
    return Path(name).name.startswith(cfg["data"]["synthetic_prefix"])


def assert_no_synthetic(names: list[str], cfg: dict, where: str) -> None:
    """Synthetic sessions are for training only: never in data/test or in an evaluation."""
    bad = [n for n in names if is_synthetic(n, cfg)]
    if bad:
        raise AssertionError(f"synthetic sessions in {where} (training only!): {bad}")


def attack_events(labels: np.ndarray) -> list[tuple[int, int, str]]:
    """Contiguous runs of one attack type: (first_step, last_step, type)."""
    events, i, n = [], 0, len(labels)
    while i < n:
        if labels[i] in ATTACK_TYPES:
            j = i
            while j + 1 < n and labels[j + 1] == labels[i]:
                j += 1
            events.append((i, j, labels[i]))
            i = j + 1
        else:
            i += 1
    return events
