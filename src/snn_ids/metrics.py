"""Event-level detection metrics shared by train.py (model selection) and evaluate.py."""
from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

from .labels import ATTACK_TYPES, NORMAL, attack_events


@dataclass
class Metrics:
    events: list[dict] = field(default_factory=list)   # one per attack event
    false_alarms: int = 0
    normal_steps: int = 0
    interval_s: float = 2.0

    def add(self, labels: np.ndarray, alerts: np.ndarray, out_names: list[str],
            grace: int, interval_s: float, session: str = "") -> None:
        """alerts: (N, O) 0/1 alert flags, one column per output neuron (or rule set)."""
        self.interval_s = interval_s
        alerts = np.asarray(alerts).reshape(len(labels), -1)
        any_alert = alerts.any(axis=1)
        covered = np.zeros(len(labels), dtype=bool)
        for a, b, kind in attack_events(labels):
            hi = min(len(labels), b + 1 + grace)
            covered[a:hi] = True
            hits = np.flatnonzero(any_alert[a:hi])
            ev = {"session": session, "type": kind, "start": a, "steps": b - a + 1,
                  "detected": bool(len(hits)), "ttd_s": None, "predicted": "missed"}
            if len(hits):
                t = a + hits[0]
                ev["ttd_s"] = float(hits[0] * interval_s)
                ev["predicted"] = out_names[int(np.flatnonzero(alerts[t])[0])]
            self.events.append(ev)
        normal = labels == NORMAL
        self.normal_steps += int(normal.sum())
        self.false_alarms += int((any_alert & normal & ~covered).sum())

    @property
    def normal_hours(self) -> float:
        return self.normal_steps * self.interval_s / 3600

    @property
    def fa_per_hour(self) -> float:
        return self.false_alarms / self.normal_hours if self.normal_hours else float("nan")

    def detection_rate(self, kind: str | None = None) -> float:
        ev = [e for e in self.events if kind is None or e["type"] == kind]
        return sum(e["detected"] for e in ev) / len(ev) if ev else float("nan")

    def median_ttd(self, kind: str | None = None) -> float:
        t = [e["ttd_s"] for e in self.events if e["detected"] and (kind is None or e["type"] == kind)]
        return float(np.median(t)) if t else float("nan")

    def confusion(self, out_names: list[str]) -> dict[str, dict[str, int]]:
        cols = [*out_names, "missed"]
        m = {k: {c: 0 for c in cols} for k in ATTACK_TYPES}
        for e in self.events:
            m[e["type"]][e["predicted"]] += 1
        return m

    def score(self, fa_penalty: float = 0.1) -> float:
        """Single number for model selection: detection rate minus a false-alarm penalty."""
        dr = self.detection_rate()
        return (0.0 if np.isnan(dr) else dr) - fa_penalty * self.fa_per_hour
