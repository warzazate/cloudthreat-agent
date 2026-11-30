"""Run the gap benchmark: rules alone, or rules + agent (--agent, needs a local Ollama).

python scripts/measure_gaps.py [--agent] [--model cloudthreat-llm] [--out results.json]
"""

import argparse
import json
from pathlib import Path

from cloudthreat.agent.loop import DEFAULT_MODEL, cached, ollama_chat
from cloudthreat.gaps import load, measure

ROOT = Path(__file__).parents[1]


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--agent", action="store_true")
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--cache-dir", type=Path, default=Path.home() / ".cache" / "cloudthreat" / "llm")
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    chat = cached(ollama_chat(a.model), a.cache_dir, a.model) if a.agent else None
    results = []
    for name, case in load(ROOT / "ground_truth" / "gaps.yaml").items():
        r = measure(ROOT / "benchmarks" / "gaps" / name, case, chat, a.model)
        results.append(r)
        print(r.model_dump_json(), flush=True)
    found = sum(r.rules_found for r in results)
    total = sum(r.expected for r in results)
    print(
        f"rules: {found}/{total} expected paths, {sum(r.rules_false_hops for r in results)} false"
    )
    if a.agent:
        right = sum(r.agent_right or 0 for r in results)
        wrong = sum(r.agent_wrong or 0 for r in results)
        print(
            f"agent: {right} right / {wrong} wrong hypotheses, "
            f"{sum(r.agent_false_hops or 0 for r in results)} false hops, "
            f"{sum(r.agent_verified_new or 0 for r in results)} new verified paths"
        )
    if a.out:
        a.out.write_text(json.dumps([r.model_dump() for r in results], indent=2))


if __name__ == "__main__":
    main()
