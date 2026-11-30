"""Gap benchmark: paths the rules miss (ground_truth/gaps.yaml, benchmarks/gaps/<case>/).

Measures the rules alone, then optionally the agent: expected paths the rules find, agent
hypotheses that contain the gap hop (right) or not (wrong), and hops known not to exist.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel

from cloudthreat import rules
from cloudthreat.agent.loop import ChatFn, run_agent
from cloudthreat.agent.tools import Toolbox
from cloudthreat.graph.build import build_graph
from cloudthreat.parsers.terraform_hcl import parse_dir
from cloudthreat.paths import find_chains


class CaseResult(BaseModel):
    case: str
    expected: int
    rules_found: int
    rules_false_hops: int
    agent_verified_new: int | None = None
    agent_right: int | None = None  # hypotheses containing a gap hop
    agent_wrong: int | None = None
    agent_false_hops: int | None = None
    agent_seconds: float | None = None


@contextmanager
def _without(disabled: list[str]) -> Iterator[None]:
    # shortcut: swaps the module-level rule list (find_paths reads it at call time);
    # pass the rules explicitly if this ever runs concurrently
    saved = rules.RULES
    rules.RULES = [r for r in saved if r.id not in disabled]
    try:
        yield
    finally:
        rules.RULES = saved


def _hops(nodes: list[str]) -> set[tuple[str, str]]:
    return set(zip(nodes, nodes[1:], strict=False))


def _false(path: list[str], forbidden: set[tuple[str, ...]], trapped: set[str]) -> bool:
    return bool(_hops(path) & forbidden) or (bool(path) and path[0] in trapped)


def measure(
    case_dir: Path, case: dict[str, Any], chat: ChatFn | None = None, model: str = ""
) -> CaseResult:
    expected = case.get("expected") or []
    forbidden = {tuple(h) for h in case.get("forbidden") or []}
    trapped = set(case.get("forbidden_sources") or [])
    gaps = {tuple(e["gap_hop"]) for e in expected}
    with _without(case.get("disable_rules") or []):
        inv = parse_dir(case_dir)
        g = build_graph(inv)
        chains = [
            [c.entry] + [lk.target for lk in c.links] for c in find_chains(g, rules.find_paths(g))
        ]
        res = CaseResult(
            case=case_dir.name,
            expected=len(expected),
            rules_found=sum(e["nodes"] in chains for e in expected),
            rules_false_hops=sum(_false(c, forbidden, trapped) for c in chains),
        )
        if chat is None:
            return res
        r = run_agent(Toolbox(case_dir, inv, g, []), chat, model)
    hyps = [[h.hops[0].src] + [x.dst for x in h.hops] for h in r.hypotheses]
    verified = [[p["hops"][0]["src"]] + [x["dst"] for x in p["hops"]] for p in r.verified_paths]
    return res.model_copy(
        update={
            "agent_verified_new": r.new_verified_paths,
            "agent_right": sum(bool(_hops(h) & gaps) for h in hyps),
            "agent_wrong": sum(not _hops(h) & gaps for h in hyps),
            "agent_false_hops": sum(_false(p, forbidden, trapped) for p in hyps + verified),
            "agent_seconds": r.seconds,
        }
    )


def load(truth: Path) -> dict[str, dict[str, Any]]:
    cases: dict[str, dict[str, Any]] = yaml.safe_load(truth.read_text(encoding="utf-8"))["cases"]
    return cases
