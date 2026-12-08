"""Translate the tiny RouterOS-script subset used in the body of snnCore into Python, so the
GENERATED script logic can be executed and compared with intsim in pytest.

Supported (and nothing else, on purpose): comments, `:global x` (ignored: state lives in the
namespace), `:local x EXPR`, `:set x EXPR`, multi-line `:if (C) do={` / `} else={` / `}`,
`:log ...` and `$snnAct out=N` (recorded as events). Expressions: `$var`, `($raw->i)`,
integers, + - * >> << & |, comparisons (= is equality).
"""
from __future__ import annotations

import re

_VAR = re.compile(r"\$([A-Za-z][A-Za-z0-9]*)")
_IDX = re.compile(r"\(\$([A-Za-z][A-Za-z0-9]*)->(\d+)\)")
_EQ = re.compile(r"(?<![<>!=])=(?!=)")


def expr(e: str) -> str:
    e = _IDX.sub(r"\1[\2]", e)
    e = _VAR.sub(r"\1", e)
    return _EQ.sub("==", e)


def translate(lines: list[str]) -> str:
    out, depth = [], 0
    for raw in lines:
        s = raw.strip()
        pad = "    " * depth
        if not s or s.startswith("#") or s.startswith(":global "):
            continue
        if s.startswith(":if (") and s.endswith(") do={"):
            out.append(f"{pad}if {expr(s[4:-5])}:")
            depth += 1
        elif s == "} else={":
            out.append("    " * (depth - 1) + "else:")
        elif s == "}":
            depth -= 1
        elif s.startswith(":local ") or s.startswith(":set "):
            _, name, rest = s.split(" ", 2)
            out.append(f"{pad}{name} = {expr(rest)}")
        elif s.startswith(":log "):
            out.append(f"{pad}_events.append(('log', {s!r}))")
        elif s.startswith("$snnAct "):
            out.append(f"{pad}_events.append(('act', {s.split('=')[1]}))")
        else:
            raise ValueError(f"statement outside the supported subset: {s!r}")
        # every block opened above must get a body even when only comments follow
        if out and out[-1].endswith(":"):
            out.append("    " * depth + "pass")
    if depth != 0:
        raise ValueError("unbalanced braces")
    return "\n".join(out)


def core_lines(script: str) -> list[str]:
    lines = script.splitlines()
    a = next(i for i, l in enumerate(lines) if ">>> core begin" in l)
    b = next(i for i, l in enumerate(lines) if "<<< core end" in l)
    return lines[a + 1:b]


class TranslatedCore:
    """Runs the translated snnCore with persistent RouterOS-like globals."""

    def __init__(self, script: str, state_globals: list[str]):
        self.code = compile(translate(core_lines(script)), "<snnCore>", "exec")
        self.ns = {g: 0 for g in state_globals}
        self.ns["snnReplaying"] = 0

    def step(self, raw: list[int]) -> dict:
        self.ns["raw"] = list(raw)
        self.ns["_events"] = []
        exec(self.code, self.ns)
        return self.ns
