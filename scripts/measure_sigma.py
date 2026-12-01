"""Measure LLM-written Sigma rules against the verifier and the templates (S9 step 3).

python scripts/measure_sigma.py --model cloudthreat-llm-9b --out /tmp/sigma.json
The Ollama server comes from OLLAMA_HOST. One JSON line per rule and mode, then a summary.
"""

import argparse
import json
from pathlib import Path

from cloudthreat.agent.loop import DEFAULT_MODEL, cached, ollama_chat
from cloudthreat.detections.catalog import SPECS
from cloudthreat.detections.draft import compare, draft


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--rule", action="append", help="rule id (repeatable); default: all")
    p.add_argument("--cache-dir", type=Path, default=Path.home() / ".cache" / "cloudthreat" / "llm")
    p.add_argument("--out", type=Path)
    p.add_argument("--mode", choices=("guided", "blind"), help="one mode only; default: both")
    args = p.parse_args()
    # cap: a reasoning model at temperature 0 can loop until the HTTP timeout
    chat = cached(
        ollama_chat(args.model, options={"num_predict": 4096}), args.cache_dir, args.model
    )
    rows = []
    for rule_id in args.rule or sorted(SPECS, key=lambda r: int(r[1:])):
        for guided in [m == "guided" for m in ((args.mode,) if args.mode else ("guided", "blind"))]:
            d = draft(rule_id, chat, guided)
            row = {
                "rule": rule_id,
                "mode": d.mode,
                "ok": bool(d.verdict and d.verdict.ok),
                "first_try": d.attempts == 1 and bool(d.verdict and d.verdict.ok),
                "attempts": d.attempts,
                "seconds": d.seconds,
                "first_errors": d.first_errors,
                "errors": d.verdict.errors if d.verdict else [],
                "compare": compare(d),
                "kql": d.verdict.kql if d.verdict else None,
                "text": d.text,
            }
            rows.append(row)
            print(
                json.dumps(
                    {k: row[k] for k in ("rule", "mode", "ok", "first_try", "seconds")}
                    | {
                        "missed": row["compare"].get("operations_missed"),
                        "added": row["compare"].get("fields_added"),
                    }
                ),
                flush=True,
            )
    for mode in ("guided", "blind"):
        rs = [r for r in rows if r["mode"] == mode]
        full = [r for r in rs if r["ok"] and not r["compare"]["operations_missed"]]
        print(
            f"{mode}: {sum(r['ok'] for r in rs)}/{len(rs)} accepted "
            f"({sum(r['first_try'] for r in rs)} first try), "
            f"{len(full)} cover every operation of the rule"
        )
    if args.out:
        args.out.write_text(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
