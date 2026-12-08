"""lab/normal_traffic.py: packets, plan and the stdlib-only promise (runs on any lab PC)."""
import ast
import random
import struct
import sys
from argparse import Namespace

from snn_ids.config import REPO

sys.path.insert(0, str(REPO / "lab"))
import normal_traffic as nt  # noqa: E402


def test_dns_query_is_well_formed():
    q = nt.dns_query("files.lab", 0x1234)
    txid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", q[:12])
    assert (txid, flags, qd, an, ns, ar) == (0x1234, 0x0100, 1, 0, 0, 0)
    assert q[12:] == b"\x05files\x03lab\x00" + b"\x00\x01\x00\x01"


def test_ntp_request():
    assert len(nt.ntp_request()) == 48 and nt.ntp_request()[0] == 0x1B


def test_plan_rates_and_order():
    rates = {"dns": 10.0, "ntp": 300.0}
    ev = list(nt.plan(rates, random.Random(0), 36_000))
    ts = [t for t, _ in ev]
    assert ts == sorted(ts) and ts[-1] <= 36_000
    n_dns = sum(k == "dns" for _, k in ev)
    n_ntp = sum(k == "ntp" for _, k in ev)
    assert 1500 < n_dns < 3600          # 3600 if always active, fewer due to idle breaks
    assert 100 < n_ntp < 140            # ntp keeps running during idle breaks


def test_optional_actions_switch_off():
    a = Namespace(profile="user", rate=[], fileserver=None, ssh_key=None, ssh_bad_key=None)
    r = nt.rates_for(a)
    assert r["files"] == r["ssh_ok"] == r["ssh_reject"] == 0 and r["dns"] > 0


def test_stdlib_only():
    tree = ast.parse((REPO / "lab" / "normal_traffic.py").read_text())
    mods = {n.names[0].name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import)}
    mods |= {n.module.split(".")[0] for n in ast.walk(tree)
             if isinstance(n, ast.ImportFrom) and n.module and n.level == 0}
    assert mods <= set(sys.stdlib_module_names), mods - set(sys.stdlib_module_names)
