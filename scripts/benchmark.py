"""S11 benchmark: every measure of the README table, from the labs checked out in labs/
(git submodule update --init) and the ground truth files. Deterministic: no LLM, no network.

- XMGoat (5 scenarios): expected chains (nodes and rule of each hop) found, as published and
  obfuscated (scripts/obfuscate_lab.py: neutral names, against contamination);
- unseen projects (ground_truth/unseen.yaml, written before the first run): (entry, crown
  jewel) pairs, recall and precision; the score of the first run is kept in that file;
- gap benchmark (ground_truth/gaps.yaml): paths no rule should miss, and false hops;
- detection: share of the hops of found chains whose rule has a Sigma / KQL rule.

Usage: python scripts/benchmark.py   (prints a Markdown table)
"""

import importlib.util
import sys
import tempfile
from pathlib import Path

import yaml

from cloudthreat.detections.catalog import SPECS
from cloudthreat.gaps import load, measure
from cloudthreat.graph.build import build_graph
from cloudthreat.models import AttackChain
from cloudthreat.parsers.terraform_hcl import parse_dir
from cloudthreat.paths import find_chains
from cloudthreat.rules import find_paths

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("obf", ROOT / "scripts" / "obfuscate_lab.py")
if _spec is None or _spec.loader is None:
    raise ImportError("scripts/obfuscate_lab.py")
obf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(obf)


def chains(path: Path) -> list[AttackChain]:
    g = build_graph(parse_dir(path))
    return find_chains(g, find_paths(g))


def signature(c: AttackChain) -> tuple[tuple[str, ...], tuple[str, ...]]:
    return (c.entry, *(link.target for link in c.links)), tuple(x.rule_id for x in c.links)


def xmgoat(obfuscated: bool) -> tuple[int, int, list[AttackChain]]:
    """(expected chains found, expected, all chains found). A found chain the lab solution
    does not describe is not judged: the solutions list one intended path per scenario."""
    gt = yaml.safe_load((ROOT / "ground_truth" / "xmgoat.yaml").read_text())["scenarios"]
    hit = total = 0
    every: list[AttackChain] = []
    for scenario, spec in gt.items():
        src = ROOT / "labs" / "xmgoat" / "scenarios" / scenario
        with tempfile.TemporaryDirectory() as tmp:
            mapping = obf.obfuscate(src, Path(tmp)) if obfuscated else {}
            found = chains(Path(tmp) if obfuscated else src)
        every += found
        sigs = {signature(c) for c in found}
        for p in spec["paths"]:
            total += 1
            nodes = tuple(obf.rename(n, mapping) for n in p["nodes"])
            hit += (nodes, tuple(p["rules"])) in sigs
    return hit, total, every


def unseen() -> tuple[int, int, int, list[AttackChain]]:
    """(expected pairs found, expected, pairs found, all chains found)."""
    gt = yaml.safe_load((ROOT / "ground_truth" / "unseen.yaml").read_text())["projects"]
    hit = expected = found_n = 0
    every: list[AttackChain] = []
    for name, p in gt.items():
        found = chains(ROOT / "labs" / "unseen" / name / p["dir"])
        every += found
        pairs = {(c.entry, c.target) for c in found}
        exp = {tuple(e) for e in p["expected"]}
        hit, expected, found_n = hit + len(exp & pairs), expected + len(exp), found_n + len(pairs)
    return hit, expected, found_n, every


def pct(a: int, b: int) -> str:
    return f"{100 * a / b:.0f} %" if b else "n/a"


def main() -> None:
    if not (ROOT / "labs" / "xmgoat" / "scenarios").is_dir():
        sys.exit("labs not checked out: git submodule update --init")
    x_hit, x_total, x_chains = xmgoat(False)
    o_hit, o_total, _ = xmgoat(True)
    u_hit, u_exp, u_found, u_chains = unseen()
    gaps = [
        measure(ROOT / "benchmarks" / "gaps" / n, c)
        for n, c in load(ROOT / "ground_truth" / "gaps.yaml").items()
    ]
    g_found, g_exp = sum(r.rules_found for r in gaps), sum(r.expected for r in gaps)
    g_false = sum(r.rules_false_hops for r in gaps)
    x_pairs = {(c.entry, c.target) for c in x_chains}
    hops = [link.rule_id for c in x_chains + u_chains for link in c.links]
    detected = sum(h in SPECS for h in hops)
    rows = [
        ("XMGoat, expected chains found", f"{x_hit}/{x_total}", pct(x_hit, x_total)),
        ("XMGoat, other (entry, jewel) pairs found, not judged", str(len(x_pairs) - x_hit), ""),
        ("XMGoat obfuscated, expected chains found", f"{o_hit}/{o_total}", pct(o_hit, o_total)),
        ("Unseen projects, expected pairs found (recall)", f"{u_hit}/{u_exp}", pct(u_hit, u_exp)),
        (
            "Unseen projects, found pairs expected (precision)",
            f"{u_hit}/{u_found}",
            pct(u_hit, u_found),
        ),
        ("Gap benchmark, paths found by the rules", f"{g_found}/{g_exp}", pct(g_found, g_exp)),
        ("Gap benchmark, false hops", str(g_false), ""),
        (
            "Hops of found chains with a Sigma / KQL rule",
            f"{detected}/{len(hops)}",
            pct(detected, len(hops)),
        ),
    ]
    print("| Measure | Count | Rate |\n|---|---|---|")
    print("\n".join(f"| {a} | {b} | {c} |" for a, b, c in rows))


if __name__ == "__main__":
    main()
