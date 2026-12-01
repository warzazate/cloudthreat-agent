"""Gap benchmark: paths the rules miss (ground_truth/gaps.yaml, benchmarks/gaps/<case>/).

Measures the rules alone, then optionally the agent: expected paths the rules find, agent
hypotheses that contain the gap hop (right) or not (wrong), and hops known not to exist.
"""

from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel

from cloudthreat import rules
from cloudthreat.agent.candidates import candidates, regex_judge
from cloudthreat.agent.docsearch import DocSearch
from cloudthreat.agent.loop import ChatFn, judge_candidates, run_agent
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
    agent_bad_citations: int | None = None  # hypotheses dropped by the documentation check
    ref_right: int | None = None  # no-LLM reference: regex over granted operations
    ref_wrong: int | None = None
    ref_false: int | None = None
    judge_right: int | None = None  # LLM judging the enumerated candidates
    judge_wrong: int | None = None
    judge_false: int | None = None
    agent_right_union: int | None = None  # same scores, keeping every proposed hypothesis
    agent_false_union: int | None = None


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
    case_dir: Path,
    case: dict[str, Any],
    chat: ChatFn | None = None,
    model: str = "",
    docs: dict[str, str] | None = None,
    samples: int = 1,
    votes: int = 1,
    judge: bool = False,
    examples: bool = False,
    search: DocSearch | None = None,
    reason: bool = False,
) -> CaseResult:
    """samples agent runs; a hypothesis is kept if at least `votes` runs propose it."""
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
        tb = Toolbox(case_dir, inv, g, [], docs)
        if docs:
            ref = [[p, ident] for p, _, ident, ops in candidates(tb) if regex_judge(ops)]
            res = res.model_copy(
                update={
                    "ref_right": sum(bool(_hops(h) & gaps) for h in ref),
                    "ref_wrong": sum(not _hops(h) & gaps for h in ref),
                    "ref_false": sum(_false(h, forbidden, trapped) for h in ref),
                }
            )
        if chat is None:
            return res
        if judge:  # the model only judges what the code enumerated, no exploration
            kept = [
                [p, ident]
                for p, ident, _ in judge_candidates(
                    tb, chat, samples, votes, examples, search, reason
                )
            ]
            return res.model_copy(
                update={
                    "judge_right": sum(bool(_hops(h) & gaps) for h in kept),
                    "judge_wrong": sum(not _hops(h) & gaps for h in kept),
                    "judge_false": sum(_false(h, forbidden, trapped) for h in kept),
                }
            )
        runs = [run_agent(tb, chat, model) for _ in range(samples)]
    proposed = Counter(
        path
        for r in runs
        for path in {tuple([h.hops[0].src] + [x.dst for x in h.hops]) for h in r.hypotheses}
    )
    hyps = [list(p) for p, n in proposed.items() if n >= votes]
    union = [list(p) for p in proposed]
    verified = [
        [p["hops"][0]["src"]] + [x["dst"] for x in p["hops"]]
        for r in runs
        for p in r.verified_paths
    ]
    return res.model_copy(
        update={
            "agent_verified_new": max(r.new_verified_paths for r in runs),
            "agent_bad_citations": sum(
                "citation" in x  # hypotheses dropped by the doc check, not verify_path results
                for r in runs
                for x in r.rejected
            ),
            "agent_right": sum(bool(_hops(h) & gaps) for h in hyps),
            "agent_wrong": sum(not _hops(h) & gaps for h in hyps),
            "agent_false_hops": sum(_false(p, forbidden, trapped) for p in hyps + verified),
            "agent_right_union": sum(bool(_hops(h) & gaps) for h in union),
            "agent_false_union": sum(_false(p, forbidden, trapped) for p in union),
            "agent_seconds": round(sum(r.seconds for r in runs), 1),
        }
    )


def load(truth: Path) -> dict[str, dict[str, Any]]:
    cases: dict[str, dict[str, Any]] = yaml.safe_load(truth.read_text(encoding="utf-8"))["cases"]
    return cases
