"""Baseline: plain threshold rules on the same raw features, for comparison with the SNN.

Rule per feature f:  alert if  sum of raw_f over the last `window_steps` steps  > thr_f
(e.g. "ssh_new > 10 within 30 s", "psd > 0"). thr_f is fitted on the TRAINING split as the
`normal_quantile` of that rolling sum over all-normal windows, so with quantile 1.0 the rule
never fires on training normal traffic. The same cooldown as the SNN decision rule applies.
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from .features import feature_order
from .labels import NORMAL, Session


def _rolling_sum(x: np.ndarray, w: int) -> np.ndarray:
    c = np.cumsum(np.concatenate([np.zeros((1, x.shape[1]), dtype=np.int64), x]), axis=0)
    out = c[1:] - c[np.maximum(np.arange(1, len(x) + 1) - w, 0)]
    return out


def fit(sessions: list[Session], cfg: dict) -> dict:
    b = cfg["baseline"]
    order = feature_order(cfg)
    idx = [order.index(f) for f in b["features"]]
    w = b["window_steps"]
    sums = []
    for s in sessions:
        rs = _rolling_sum(s.raw[:, idx], w)
        normal_win = _rolling_sum((s.labels != NORMAL).astype(np.int64)[:, None], w)[:, 0] == 0
        sums.append(rs[normal_win])
    allsums = np.concatenate(sums)
    thr = np.quantile(allsums, b["normal_quantile"], axis=0)
    return {"window_steps": w, "cooldown_steps": cfg["decision"]["cooldown_steps"],
            "rules": {f: int(np.ceil(t)) for f, t in zip(b["features"], thr)},
            "fitted_on": [s.name for s in sessions]}


def run(rules: dict, raw: np.ndarray, cfg: dict) -> tuple[np.ndarray, list[list[str]]]:
    """Returns per-step alert flags and, per step, which rules fired."""
    order = feature_order(cfg)
    feats = list(rules["rules"])
    idx = [order.index(f) for f in feats]
    thr = np.array([rules["rules"][f] for f in feats])
    over = _rolling_sum(raw[:, idx], rules["window_steps"]) > thr
    alerts = np.zeros(len(raw), dtype=np.int64)
    fired: list[list[str]] = [[] for _ in range(len(raw))]
    cd = 0
    for t in range(len(raw)):
        if cd > 0:
            cd -= 1
        if cd == 0 and over[t].any():
            alerts[t] = 1
            fired[t] = [f for f, o in zip(feats, over[t]) if o]
            cd = rules["cooldown_steps"]
    return alerts, fired


def save(rules: dict, path: Path) -> None:
    path.write_text(json.dumps(rules, indent=2))
