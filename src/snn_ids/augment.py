"""Synthetic training sequences from real recordings (TRAINING SPLIT ONLY).

Counter deltas are additive, so an attack's *excess* over normal traffic can be laid on
top of any other normal stretch:
  * attack excess = attack rows - median of the session's normal rows (clipped at 0),
  * intensity scaled by a log-uniform factor in `intensity`,
  * time-stretched by a factor in `stretch`, placed at a random offset (time shift),
  * normal background = block bootstrap of normal rows (keeps short-term structure),
  * +-`noise` integer jitter, only on `noise_features` (udp, conntrack: rarely 0). Noise on
    sparse features (psd, ssh_fail, winbox_new, ...) clipped at 0 would only push them up
    and put fake scans / failed logins into normal traffic.
Every sample records its provenance. Never call this on validation or test sessions.
"""
from __future__ import annotations

import numpy as np

from .features import feature_order
from .labels import IGNORE, NORMAL, Session, attack_events


def _normal_blocks(sessions: list[Session], block: int) -> list[np.ndarray]:
    """Contiguous all-normal stretches of length `block`, as (block, F) arrays."""
    out = []
    for s in sessions:
        ok = s.labels == NORMAL
        i = 0
        while i + block <= len(s):
            if ok[i:i + block].all():
                out.append(s.raw[i:i + block])
                i += block
            else:
                i += 1
    return out


def _attack_excess(sessions: list[Session], level_idx: list[int]) -> list[dict]:
    segs = []
    for s in sessions:
        normal = s.raw[s.labels == NORMAL]
        base = np.median(normal, axis=0) if len(normal) else np.zeros(s.raw.shape[1])
        for a, b, kind in attack_events(s.labels):
            ex = np.clip(s.raw[a:b + 1] - base, 0, None)
            segs.append({"excess": ex, "type": kind, "session": s.name, "steps": [a, b]})
    return segs


def _stretch(ex: np.ndarray, factor: float) -> np.ndarray:
    n = max(1, int(round(len(ex) * factor)))
    src = np.linspace(0, len(ex) - 1, n)
    lo = np.floor(src).astype(int)
    hi = np.minimum(lo + 1, len(ex) - 1)
    w = (src - lo)[:, None]
    return ex[lo] * (1 - w) + ex[hi] * w


def augment(sessions: list[Session], cfg: dict) -> list[Session]:
    a = cfg["augment"]
    rng = np.random.default_rng(a["seed"])
    order = feature_order(cfg)
    level_idx = [order.index(f) for f in cfg["features"]["level_features"]]
    noisy = np.zeros(len(order), dtype=bool)
    noisy[[order.index(f) for f in a["noise_features"]]] = True
    blocks = _normal_blocks(sessions, a["block_len"])
    segs = _attack_excess(sessions, level_idx)
    if not blocks:
        raise ValueError("no normal stretches to bootstrap from")
    L, out = a["sample_steps"], []
    for n in range(a["n_samples"]):
        nb = -(-L // a["block_len"])
        pick = rng.integers(0, len(blocks), nb)
        X = np.concatenate([blocks[i] for i in pick])[:L].astype(np.float64)
        labels = np.full(L, NORMAL, dtype=object)
        prov = {"sample": n, "normal_blocks": len(pick), "attack": None}
        if segs and rng.random() < a["attack_fraction"]:
            seg = segs[rng.integers(0, len(segs))]
            scale = float(np.exp(rng.uniform(*np.log(a["intensity"]))))
            stretch = float(rng.uniform(*a["stretch"]))
            ex = _stretch(seg["excess"], stretch)[: L - 10] * scale
            off = int(rng.integers(0, L - len(ex)))
            X[off:off + len(ex)] += ex
            labels[off:off + len(ex)] = seg["type"]
            # the edges of a scaled/stretched window are as fuzzy as hand-written times
            m = cfg["labels"]["margin_steps"]
            for j in [*range(max(0, off - m), off), *range(off + len(ex), min(L, off + len(ex) + m))]:
                labels[j] = IGNORE
            prov["attack"] = {"from": seg["session"], "steps": seg["steps"], "type": seg["type"],
                              "scale": round(scale, 3), "stretch": round(stretch, 3), "offset": off}
        X = np.rint(X) + rng.integers(-a["noise"], a["noise"] + 1, X.shape) * noisy
        X = np.clip(X, 0, None).astype(np.int64)
        ts = np.arange(1, L + 1, dtype=np.int64) * int(cfg["sampling"]["interval_s"] * 1000)
        out.append(Session(f"aug{n:04d}", ts, X, labels, [prov]))
    return out
