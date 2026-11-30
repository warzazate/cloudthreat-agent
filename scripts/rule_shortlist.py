"""Rule shortlist, no LLM: azurerm resource types that run under a managed identity, that no rule
covers, and whose Azure operations look like "make it run something of my choice".

The output is a reading list for a human, never a rule: each hit must be sourced (Microsoft doc
or published research) before it becomes Rnn.

Inputs are documentation clones, read as data (no code executed):
  git clone --depth 1 --filter=blob:none --sparse https://github.com/hashicorp/terraform-provider-azurerm
    then: git sparse-checkout set website/docs/r
  git clone --depth 1 --filter=blob:none --sparse https://github.com/MicrosoftDocs/azure-docs
    then: git sparse-checkout set articles/role-based-access-control/permissions

python scripts/rule_shortlist.py --tf-docs DIR --perms-docs DIR [--out shortlist.json]
"""

import argparse
import json
import re
from pathlib import Path
from typing import Any

from cloudthreat.graph.build import resource_kind

OPERATION = re.compile(r"^>?\s*\|\s*`?(microsoft\.[a-z0-9.]+/[^\s|`]+)`?\s*\|", re.M | re.I)
IDENTITY_ARG = re.compile(r"^\*\s+`identity`\s+-", re.M)
ARM_TYPE = re.compile(r"/providers/(Microsoft\.[A-Za-z]+)/([A-Za-z]+)")

# operation-name fragments that suggest code, a job or a request run by the resource itself
# shortcut: name heuristics miss paths hidden in a generic */write (e.g. APIM policies), widen here
PATTERNS = {
    "run_command": re.compile(r"runcommand", re.I),
    "extension": re.compile(r"/extensions/write$", re.I),
    "exec": re.compile(r"/(exec|execute|debug)/action$", re.I),
    "script": re.compile(r"(scripts?|notebooks?|runbooks?)/write$", re.I),
    "pipeline": re.compile(
        r"(pipelines|dataflows|sparkjobdefinitions)/(write|createrun/action)$", re.I
    ),
    "job": re.compile(r"/(jobs|tasks|schedules)/(write|start/action|run/action)$", re.I),
    "deployment_script": re.compile(r"deploymentscripts/write$", re.I),
    "policy": re.compile(r"/apis?/policies/write$|/policies/write$", re.I),
}


def operations(perms_docs: Path) -> set[str]:
    return {
        m.group(1)
        for f in perms_docs.glob("*.md")
        for m in OPERATION.finditer(f.read_text(encoding="utf-8"))
    }


def hits(ops: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for op in ops:
        for name, rx in PATTERNS.items():
            if rx.search(op):
                out.setdefault(name, []).append(op)
    return out


def shortlist(tf_docs: Path, ops: set[str]) -> list[dict[str, Any]]:
    rows = []
    for f in sorted(tf_docs.glob("*.html.markdown")):
        text = f.read_text(encoding="utf-8")
        rtype = "azurerm_" + f.name.removesuffix(".html.markdown")
        if not IDENTITY_ARG.search(text) or resource_kind(rtype):
            continue
        m = ARM_TYPE.search(text)
        arm = f"{m.group(1)}/{m.group(2)}" if m else None
        own = sorted(o for o in ops if arm and o.lower().startswith(arm.lower() + "/"))
        rows.append({"type": rtype, "arm_type": arm, "operations": len(own), "hits": hits(own)})
    return rows


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--tf-docs", type=Path, required=True, help="azurerm website/docs/r")
    p.add_argument("--perms-docs", type=Path, required=True, help="azure-docs permissions dir")
    p.add_argument("--out", type=Path)
    args = p.parse_args()
    ops = operations(args.perms_docs)
    rows = shortlist(args.tf_docs, ops)
    found = [r for r in rows if r["hits"]]
    blind = [r["type"] for r in rows if not r["operations"]]
    print(f"{len(ops)} operations; {len(rows)} uncovered identity types; {len(found)} with hits")
    for r in found:
        print(f"{r['type']:<50} {r['arm_type']:<45} " + ", ".join(sorted(r["hits"])))
    print(f"no operation found for {len(blind)} types: {', '.join(blind)}")
    if args.out:
        args.out.write_text(json.dumps(rows, indent=1))


if __name__ == "__main__":
    main()
