import sys
from pathlib import Path

import numpy as np
import pytest
import torch

sys.path.insert(0, str(Path(__file__).parent))

from snn_ids.config import load_config
from snn_ids.model import SNN
from snn_ids.placeholder_data import make_session
from snn_ids.train import make_int_model


@pytest.fixture(scope="session")
def cfg():
    return load_config()


@pytest.fixture(scope="session")
def sessions(cfg):
    """A few short placeholder sessions (raw deltas) generated in memory."""
    rng = np.random.default_rng(123)
    c = dict(cfg)
    c["placeholder"] = dict(cfg["placeholder"], session_steps=900)
    return [make_session(rng, c, 0)[1] for _ in range(3)]


@pytest.fixture(scope="session")
def net_and_model(cfg):
    """An untrained but spiking quantised net (random weights) and its integer export."""
    torch.manual_seed(0)
    net = SNN(len(cfg["features"]["order"]), cfg["model"], cfg["train"]["surrogate_slope"])
    with torch.no_grad():
        net.hidden.bias.uniform_(-20, 40)
        net.output.weight.abs_().mul_(0.6)    # output fires sometimes, not always
        net.output.bias.fill_(-30)
    return net, make_int_model(net, cfg, ["test"])
