"""Run the gap benchmark: rules alone, or rules + agent (--agent, needs a local Ollama).

python scripts/measure_gaps.py [--agent] [--model cloudthreat-llm] [--out results.json]
    [--perms-docs DIR] [--samples 5 --votes 3 --temperature 0.7]
--perms-docs: azure-docs clone (articles/role-based-access-control/permissions), gives the
agent the search_docs tool; see scripts/rule_candidates_docs.py for the clone command.
"""

import argparse
import json
from pathlib import Path

from cloudthreat.agent.docsearch import DocSearch
from cloudthreat.agent.loop import DEFAULT_MODEL, cached, ollama_chat
from cloudthreat.agent.tools import operation_docs
from cloudthreat.gaps import load, measure

ROOT = Path(__file__).parents[1]


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--agent", action="store_true")
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--cache-dir", type=Path, default=Path.home() / ".cache" / "cloudthreat" / "llm")
    p.add_argument("--out", type=Path)
    p.add_argument("--perms-docs", type=Path)
    p.add_argument("--samples", type=int, default=1)
    p.add_argument("--votes", type=int, default=1)
    p.add_argument("--temperature", type=float, default=0.0)
    p.add_argument("--judge", action="store_true", help="LLM judges enumerated candidates only")
    p.add_argument("--examples", action="store_true", help="worked examples in the judge prompt")
    p.add_argument("--think", action="store_true", help="let a thinking model reason first")
    p.add_argument(
        "--articles", type=Path, help="azure-docs articles dir: doc excerpts for --judge"
    )
    p.add_argument("--reason", action="store_true", help="free answer, op parsed after it")
    a = p.parse_args()
    docs = operation_docs(a.perms_docs) if a.perms_docs else None
    search = DocSearch.from_dir(a.articles) if a.articles else None
    chat = None
    if a.agent and a.temperature > 0:  # no cache: the samples must differ
        chat = ollama_chat(
            a.model,
            think=a.think,
            # cap: a reasoning answer that loops would hit the HTTP timeout
            options={"temperature": a.temperature, **({"num_predict": 4096} if a.reason else {})},
        )
    elif a.agent:
        chat = cached(
            ollama_chat(a.model, think=a.think),
            a.cache_dir,
            f"{a.model}{'+think' if a.think else ''}",
        )
    results = []
    for name, case in load(ROOT / "ground_truth" / "gaps.yaml").items():
        r = measure(
            ROOT / "benchmarks" / "gaps" / name,
            case,
            chat,
            a.model,
            docs,
            a.samples,
            a.votes,
            a.judge,
            a.examples,
            search,
            a.reason,
        )
        results.append(r)
        print(r.model_dump_json(), flush=True)
    found = sum(r.rules_found for r in results)
    total = sum(r.expected for r in results)
    print(
        f"rules: {found}/{total} expected paths, {sum(r.rules_false_hops for r in results)} false"
    )
    if docs:
        print(
            f"regex reference: {sum(r.ref_right or 0 for r in results)} right / "
            f"{sum(r.ref_wrong or 0 for r in results)} wrong, "
            f"{sum(r.ref_false or 0 for r in results)} false"
        )
    if a.agent and a.judge:
        print(
            f"LLM judge: {sum(r.judge_right or 0 for r in results)} right / "
            f"{sum(r.judge_wrong or 0 for r in results)} wrong, "
            f"{sum(r.judge_false or 0 for r in results)} false"
        )
    elif a.agent:
        right = sum(r.agent_right or 0 for r in results)
        wrong = sum(r.agent_wrong or 0 for r in results)
        print(
            f"agent: {right} right / {wrong} wrong hypotheses, "
            f"{sum(r.agent_false_hops or 0 for r in results)} false hops, "
            f"{sum(r.agent_verified_new or 0 for r in results)} new verified paths, "
            f"{sum(r.agent_bad_citations or 0 for r in results)} dropped by the doc check; "
            f"union of runs: {sum(r.agent_right_union or 0 for r in results)} right, "
            f"{sum(r.agent_false_union or 0 for r in results)} false"
        )
    if a.out:
        a.out.write_text(json.dumps([r.model_dump() for r in results], indent=2))


if __name__ == "__main__":
    main()
