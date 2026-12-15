"""The generated RouterOS logic (snnCore body, translated to Python) must match intsim."""
import json
import re

import pandas as pd

from rsc_translate import TranslatedCore
from snn_ids.export_routeros import (export, gen_counters, gen_install, gen_step, gen_uninstall,
                                     state_globals)
from snn_ids.intsim import IntSNN, StepResult
from snn_ids.router_tools import replay_check


def test_generated_core_matches_intsim(cfg, sessions, net_and_model):
    _, model = net_and_model
    script = gen_step(model, cfg)
    n_alerts = 0
    for raw in sessions:
        core = TranslatedCore(script, state_globals(model))
        sim = IntSNN(model)
        for row in raw.tolist():
            ns = core.step(row)
            r = sim.step(row)
            assert [ns[f"x{i}"] for i in range(len(row))] == r.x          # feature scaling
            assert ns["snnLastH"] == StepResult.mask(r.hidden_spikes)
            assert ns["snnLastO"] == StepResult.mask(r.out_spikes)
            assert ns["snnLastA"] == StepResult.mask(r.alerts)
            assert [ns[f"snnH{j}"] for j in range(len(r.v_hidden))] == r.v_hidden
            assert [ns[f"snnO{j}"] for j in range(len(r.v_out))] == r.v_out
            acts = [e for e in ns["_events"] if e[0] == "act"]
            assert len(acts) == sum(r.alerts)
            n_alerts += sum(r.alerts)
    assert n_alerts > 0, "decision logic not exercised"


def test_scaling_constants_in_script(cfg, net_and_model):
    _, model = net_and_model
    script = gen_step(model, cfg)
    for i, (s, c) in enumerate(zip(model["scaling"]["shifts"], model["scaling"]["caps"])):
        src = f"(($raw->{i}) >> {s})" if s else f"($raw->{i})"
        assert f":local x{i} {src}" in script
        assert f":if ($x{i} > {c}) do={{" in script


def test_counters_unique_comments_and_passthrough(cfg):
    text = gen_counters(cfg)
    assert text.count('remove [find where comment~"^snn-"]') == 1
    comments = re.findall(r'comment="(snn-[^"]+)"', text)
    for f in ["syn_new", "ssh_new", "winbox_new", "icmp", "udp", "invalid", "psd"]:
        assert f"snn-{f}" in comments
    for line in text.splitlines():
        if "add chain=input" in line:
            assert "action=drop" not in line and "action=reject" not in line


def test_braces_balanced(cfg, net_and_model, tmp_path):
    _, model = net_and_model
    csv = tmp_path / "s.csv"
    pd.DataFrame([[0] * 10] * 5, columns=["ts_unix_ms", *model["features"]]).to_csv(csv, index=False)
    for p in export(model, cfg, tmp_path, csv, 5):
        t = p.read_text()
        assert t.count("{") == t.count("}"), p.name


def test_replay_check_roundtrip(sessions, net_and_model):
    _, model = net_and_model
    rows = sessions[0][:200].tolist()
    sim = IntSNN(model)
    lines = []
    for i, row in enumerate(rows):
        r = sim.step(row)
        lines.append(f"12:00:00 script,info snn-replay i={i} h={StepResult.mask(r.hidden_spikes)} "
                     f"o={StepResult.mask(r.out_spikes)} a={StepResult.mask(r.alerts)} "
                     f"vo={','.join(map(str, r.v_out))} vh={','.join(map(str, r.v_hidden))}")
    assert replay_check(model, rows, lines) == []
    bad = lines[:50] + [lines[50].replace(" a=", " a=9")] + lines[51:]
    assert replay_check(model, rows, bad)


def test_logging_action_names_letters_and_digits(cfg, net_and_model, tmp_path):
    """RouterOS 7.10 (verified on the RB2011) rejects logging action names with '-'."""
    _, model = net_and_model
    csv = tmp_path / "s.csv"
    pd.DataFrame([[0] * 10] * 5, columns=["ts_unix_ms", *model["features"]]).to_csv(csv, index=False)
    names = []
    for p in export(model, cfg, tmp_path, csv, 5):
        t = p.read_text()
        names += re.findall(r"/system logging action add name=(\S+)", t)
        names += re.findall(r"/system logging add \S+ action=(\S+)", t)
        names += re.findall(r'(?:action|name)="([^"]+)"', "\n".join(
            ln for ln in t.splitlines() if "/system logging" in ln))
    assert {"snndata", "snnmem", "snnalert"} <= set(names)
    for n in names:
        assert re.fullmatch(r"[A-Za-z0-9]+", n), n


def test_counters_is_minimal(cfg):
    """Lab data collection: counting rules in input + snndata + topics=system, nothing else."""
    text = gen_counters(cfg)
    code = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    adds = [ln for ln in code if " add " in ln]
    fw = [ln for ln in adds if ln.startswith("/ip firewall filter add")]
    assert all("chain=input" in ln and "action=passthrough" in ln for ln in fw)
    assert all(ln.startswith(("/ip firewall filter add", "/system logging")) for ln in adds)
    assert sum(ln.startswith("/system logging action add name=snndata") for ln in adds) == 1
    assert sum(ln.startswith("/system logging add topics=system action=snndata") for ln in adds) == 1
    for word in ("address-list", "jump", "/user", "/ip service", "/ip dns", "dhcp", "ntp", "ssh-keys"):
        assert word not in "\n".join(code), word
    assert text.count("{") == text.count("}")


def test_uninstall_removes_only_what_we_add(cfg):
    text = gen_uninstall()
    removed = re.findall(r"^(/[a-z /-]+?) remove", text, re.M)
    assert set(removed) == {"/system scheduler", "/system logging", "/system logging action",
                            "/ip firewall filter", "/ip firewall address-list",
                            "/system script environment"}
    assert "/ip dns" not in text
