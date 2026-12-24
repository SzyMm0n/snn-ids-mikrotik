"""Random forest on the same inputs as the SNN: the "is a spiking network worth it" check.

It sees the same scaled input currents, the same training days and the same augmented
samples, and its per-step decisions go through the same m-of-n + cooldown rule. The SNN
remembers the past in its membranes; the forest gets the sum and max of the last
`window_steps` steps instead. It is far too big for the router and is never exported.
"""
from __future__ import annotations

import numpy as np
from sklearn.ensemble import RandomForestClassifier

from .features import scale_np, shifts_caps
from .labels import ATTACK_TYPES, IGNORE, Session
from .metrics import Metrics


def window_features(raw: np.ndarray, cfg: dict) -> np.ndarray:
    """(N, 3F): current value, sum and max over the last w steps (past only)."""
    x = scale_np(raw, *shifts_caps(cfg))
    w = cfg["forest"]["window_steps"]
    padded = np.concatenate([np.zeros((w - 1, x.shape[1]), dtype=x.dtype), x])
    win = np.lib.stride_tricks.sliding_window_view(padded, w, axis=0)
    return np.concatenate([x, win.sum(-1), win.max(-1)], axis=1).astype(np.float32)


def decide(fired: np.ndarray, cfg: dict) -> np.ndarray:
    """Per-step 0/1 -> alerts with the decision rule of intsim.py."""
    d = cfg["decision"]
    alerts, hist, cd = np.zeros(len(fired), dtype=np.int64), 0, 0
    full = (1 << d["n"]) - 1
    for t, s in enumerate(fired):
        hist = ((hist << 1) | int(s)) & full
        if cd > 0:
            cd -= 1
        if cd == 0 and hist.bit_count() >= d["m"]:
            alerts[t] = 1
            cd = d["cooldown_steps"]
    return alerts


class Forest:
    def __init__(self, tr: list[Session], val: list[Session], aug: list[Session], cfg: dict):
        f = cfg["forest"]
        self.cfg = cfg
        X, y = [], []
        for s in tr + aug:
            keep = s.labels != IGNORE
            X.append(window_features(s.raw, cfg)[keep])
            y.append(np.isin(s.labels, ATTACK_TYPES)[keep])
        X, y = np.concatenate(X), np.concatenate(y)
        self.clf = RandomForestClassifier(
            f["trees"], min_samples_leaf=f["min_samples_leaf"],
            max_samples=min(len(X), f["max_samples"]), class_weight="balanced",
            n_jobs=-1, random_state=f["seed"]).fit(X, y)
        self.threshold = 0.5
        if val:
            probs = [self.proba(s.raw) for s in val]
            self.threshold = max(f["thresholds"], key=lambda t: self._score(val, probs, t))

    def proba(self, raw: np.ndarray) -> np.ndarray:
        p = self.clf.predict_proba(window_features(raw, self.cfg))
        return p[:, list(self.clf.classes_).index(True)] if True in self.clf.classes_ else p[:, 0] * 0

    def _score(self, val: list[Session], probs: list[np.ndarray], thr: float) -> float:
        met = Metrics()
        for s, p in zip(val, probs):
            met.add(s.labels, decide(p >= thr, self.cfg), ["attack"],
                    self.cfg["evaluate"]["detect_grace_steps"],
                    self.cfg["sampling"]["interval_s"], s.name)
        return met.score(self.cfg["train"]["select_fa_penalty"])

    def alerts(self, raw: np.ndarray) -> np.ndarray:
        return decide(self.proba(raw) >= self.threshold, self.cfg)
