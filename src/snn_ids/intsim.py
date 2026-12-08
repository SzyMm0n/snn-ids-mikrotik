"""Pure-integer simulator: THE reference implementation of the deployed model.

Plain Python ints only (no numpy, no torch). It mirrors routeros/snn_step.rsc line by line:
the quantised torch model must match it exactly, and so must the router (replay mode).

Per time step, for raw deltas r[0..F-1]:
    x[i]  = min(r[i] >> shift[i], cap[i])                       (features.scale_int)
    hidden layer, then output layer, each neuron j:
        v = v - (v >> k) + sum_i W[j][i] * in[i] + b[j]
        if v < 0:      v = 0
        if v >= theta: spike = 1; v = 0     else spike = 0
    decision per output neuron (m of last n steps, with cooldown):
        hist = ((hist << 1) | spike) & (2**n - 1)
        if cd > 0: cd = cd - 1
        alert = (cd == 0 and popcount(hist) >= m);  if alert: cd = cooldown
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .features import scale_int


def lif_step(v: list[int], W: list[list[int]], b: list[int], k: int, theta: int,
             inp: list[int]) -> tuple[list[int], list[int]]:
    new_v, spikes = [], []
    for j in range(len(W)):
        vj = v[j] - (v[j] >> k)
        for i in range(len(inp)):
            vj += W[j][i] * inp[i]
        vj += b[j]
        if vj < 0:
            vj = 0
        if vj >= theta:
            spikes.append(1)
            vj = 0
        else:
            spikes.append(0)
        new_v.append(vj)
    return new_v, spikes


@dataclass
class StepResult:
    x: list[int]
    hidden_spikes: list[int]
    out_spikes: list[int]
    alerts: list[int]
    v_hidden: list[int]
    v_out: list[int]

    @staticmethod
    def mask(bits: list[int]) -> int:
        return sum(b << i for i, b in enumerate(bits))


class IntSNN:
    def __init__(self, model: dict):
        self.m = model
        self.shifts = model["scaling"]["shifts"]
        self.caps = model["scaling"]["caps"]
        self.h = model["hidden"]
        self.o = model["output"]
        d = model["decision"]
        self.dm, self.dn, self.dcool = d["m"], d["n"], d["cooldown_steps"]
        self.reset()

    @classmethod
    def load(cls, path: str | Path) -> "IntSNN":
        return cls(json.loads(Path(path).read_text()))

    def reset(self) -> None:
        self.vh = [0] * len(self.h["W"])
        self.vo = [0] * len(self.o["W"])
        self.hist = [0] * len(self.o["W"])
        self.cd = [0] * len(self.o["W"])

    def step(self, raw: list[int]) -> StepResult:
        x = scale_int(raw, self.shifts, self.caps)
        self.vh, sh = lif_step(self.vh, self.h["W"], self.h["b"], self.h["k"], self.h["theta"], x)
        self.vo, so = lif_step(self.vo, self.o["W"], self.o["b"], self.o["k"], self.o["theta"], sh)
        alerts = []
        full = (1 << self.dn) - 1
        for j, s in enumerate(so):
            self.hist[j] = ((self.hist[j] << 1) | s) & full
            if self.cd[j] > 0:
                self.cd[j] -= 1
            a = 0
            if self.cd[j] == 0 and bin(self.hist[j]).count("1") >= self.dm:
                a = 1
                self.cd[j] = self.dcool
            alerts.append(a)
        return StepResult(x, sh, so, alerts, list(self.vh), list(self.vo))

    def run(self, raw_rows) -> list[StepResult]:
        """Stream a whole session (state carries over) from the current state."""
        return [self.step([int(v) for v in r]) for r in raw_rows]
