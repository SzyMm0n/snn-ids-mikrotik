"""snnTorch model with quantisation-aware training (QAT).

The network is trained directly in the integer units the router uses: weights are float
parameters that are fake-quantised to integers in [-weight_max, weight_max] with a
straight-through estimator (STE), thresholds are fixed integers, and the forward pass is
the exact integer LIF update of intsim.py:

    v = v - floor(v / 2**k) + W_q x + b_q ;  v = max(v, 0) ;  spike = v >= theta ; reset to 0

All tensors are float64 holding integer values, so in eval mode the forward pass is
bit-exact with intsim (tests/test_equivalence.py checks this). Gradients come from:
  * snnTorch's fast-sigmoid surrogate for the spike (snntorch.surrogate.fast_sigmoid),
  * STE for weight rounding and for the floor in the leak (d floor(v/2^k)/dv := 2^-k,
    i.e. the leak behaves like snnTorch Leaky with beta = 1 - 2**-k),
  * the ReLU clamp of the membrane at 0.

Why not snn.Leaky itself: it cannot express the floor-shift leak, the clamp at 0 and the
same-step reset exactly, and the integer model is the real model (brief §2.5). The neuron
dynamics are the Leaky ones with beta = 1 - 2**-k and reset_mechanism="zero".
"""
from __future__ import annotations

import torch
from snntorch import surrogate
from torch import nn


def ste_round(w: torch.Tensor, lo: float, hi: float) -> torch.Tensor:
    w = torch.clamp(w, lo, hi)
    return w + (torch.round(w) - w).detach()


def ste_floor_shift(v: torch.Tensor, k: int) -> torch.Tensor:
    """floor(v / 2**k) forward (== v >> k for v >= 0), gradient 2**-k."""
    s = v / (1 << k)
    return s + (torch.floor(s) - s).detach()


class IntLIFLayer(nn.Module):
    def __init__(self, n_in: int, n_out: int, k: int, theta: int, w_max: int, b_max: int,
                 slope: float, init_scale: float):
        super().__init__()
        self.k, self.theta, self.w_max, self.b_max = k, theta, w_max, b_max
        self.weight = nn.Parameter(torch.randn(n_out, n_in, dtype=torch.float64) * init_scale)
        self.bias = nn.Parameter(torch.zeros(n_out, dtype=torch.float64))
        self.spike_fn = surrogate.fast_sigmoid(slope=slope)

    def qweight(self) -> torch.Tensor:
        return ste_round(self.weight, -self.w_max, self.w_max)

    def qbias(self) -> torch.Tensor:
        return ste_round(self.bias, -self.b_max, self.b_max)

    def step(self, inp: torch.Tensor, v: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        v = v - ste_floor_shift(v, self.k) + inp @ self.qweight().T + self.qbias()
        v = torch.relu(v)                                   # clamp at 0, like the router
        # integers: v >= theta  <=>  v - theta + 0.5 > 0 ; divide by theta to keep the
        # surrogate slope independent of the integer scale
        spk = self.spike_fn((v - self.theta + 0.5) / self.theta).to(v.dtype)
        v = v * (1.0 - spk.detach())                        # reset to zero
        return spk, v


class SNN(nn.Module):
    def __init__(self, n_features: int, mcfg: dict, slope: float):
        super().__init__()
        self.mcfg = mcfg
        H, O = mcfg["hidden"], len(mcfg["outputs"])
        self.hidden = IntLIFLayer(n_features, H, mcfg["hidden_k"], mcfg["hidden_theta"],
                                  mcfg["weight_max"], mcfg["bias_max"], slope,
                                  init_scale=mcfg["hidden_theta"] / 8)
        self.output = IntLIFLayer(H, O, mcfg["output_k"], mcfg["output_theta"],
                                  mcfg["weight_max"], mcfg["bias_max"], slope,
                                  init_scale=mcfg["output_theta"] / 4)

    def forward(self, x: torch.Tensor, state=None):
        """x: (T, B, F) integer input currents. Returns hidden spikes (T,B,H), output
        spikes (T,B,O) and the final state (vh, vo) for streaming."""
        T, B, _ = x.shape
        x = x.to(torch.float64)
        if state is None:
            vh = torch.zeros(B, self.hidden.weight.shape[0], dtype=torch.float64)
            vo = torch.zeros(B, self.output.weight.shape[0], dtype=torch.float64)
        else:
            vh, vo = state
        hs, os_ = [], []
        for t in range(T):
            sh, vh = self.hidden.step(x[t], vh)
            so, vo = self.output.step(sh, vo)
            hs.append(sh)
            os_.append(so)
        return torch.stack(hs), torch.stack(os_), (vh, vo)

    def to_int_dict(self) -> dict:
        """Integer weights exactly as the quantised forward pass uses them."""
        def layer(l: IntLIFLayer) -> dict:
            with torch.no_grad():
                return {"W": [[int(v) for v in row] for row in l.qweight().tolist()],
                        "b": [int(v) for v in l.qbias().tolist()],
                        "k": int(l.k), "theta": int(l.theta)}
        return {"hidden": layer(self.hidden), "output": layer(self.output)}
