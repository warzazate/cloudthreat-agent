"""SARIF 2.1.0 for GitHub code scanning: one result per verified attack chain.

GitHub requirements followed (docs.github.com/en/code-security/code-scanning/
integrating-with-code-scanning/sarif-support-for-code-scanning, read 2026-11-30): version 2.1.0,
at least one location per result with a start line, paths relative to the repository root,
security-severity in the rule properties (7.0 to 8.9 = high). Agent hypotheses are unverified:
they never go into SARIF.
"""

import os
from pathlib import Path
from typing import Any

from cloudthreat import __version__
from cloudthreat.agent.tools import block_header
from cloudthreat.models import Resource

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
RULE_ID = "CTA001"
# [A] a verified chain from an entry point to a crown jewel, found before deployment: high
SECURITY_SEVERITY = "8.0"


def _rule() -> dict[str, Any]:
    text = (
        "An identity can reach a crown jewel through a chain of escalation links, each one "
        "backed by a sourced rule (R10-R24) and verified on the graph built from Terraform."
    )
    return {
        "id": RULE_ID,
        "name": "VerifiedAttackPath",
        "shortDescription": {"text": "Verified attack path to a crown jewel"},
        "fullDescription": {"text": text},
        "help": {
            "text": text + " Remove or narrow the block named in the result to break the chain.",
            "markdown": text
            + "\n\nRemove or narrow the block named in the result to break the chain. "
            "Each link lists its rule, ATT&CK techniques and sources in the message.",
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security"], "security-severity": SECURITY_SEVERITY},
    }


def _anchor(chain: dict[str, Any], scan: dict[str, Any]) -> str:
    """Address of the block to show: the one whose removal breaks the chain, else the role
    assignment behind the first link, else the entry itself."""
    pair = [chain["entry"], chain["target"]]
    for fix in scan.get("remediations", []):
        if pair in fix["breaks"]:
            return str(fix["remove"])
    first = chain["links"][0]["steps"][0]
    for e in scan["graph"]["edges"]:
        if e["source"] == first["src"] and e["target"] == first["dst"] and e.get("via"):
            return str(e["via"])
    return str(chain["entry"])


def _location(address: str, resources: dict[str, Resource], source: Path) -> dict[str, Any]:
    r = resources.get(address) or resources.get(address.removesuffix(".identity"))
    if r is None:
        return {}
    path = source / r.file
    line = 1  # shortcut: line 1 when the block header is not found (generated or odd layout)
    try:
        text = path.read_text(encoding="utf-8")
        if m := block_header(r).search(text):
            line = text.count("\n", 0, m.start()) + 1
    except OSError:
        pass
    uri = Path(os.path.relpath(path, Path.cwd())).as_posix()  # GitHub: relative to repo root
    return {
        "physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}},
        "message": {"text": r.address},
    }


def _message(chain: dict[str, Any], anchor: str) -> str:
    lines = [f"{chain['entry']} can reach {chain['target']}:"]
    for i, link in enumerate(chain["links"], 1):
        lines.append(
            f"{i}. [{link['rule_id']}] {link['entry']} -> {link['target']}: {link['title']} "
            f"(ATT&CK {', '.join(link['techniques'])})"
        )
    lines.append(f"Breaking point: {anchor}.")
    if chain.get("alternatives"):
        lines.append(f"{chain['alternatives']} other chain(s) join the same two points.")
    return "\n".join(lines)


def to_sarif(scan: dict[str, Any], source: Path) -> dict[str, Any]:
    """source: the directory that was scanned, for line numbers and repository-relative URIs.
    Run from the repository root."""
    resources = {r["address"]: Resource.model_validate(r) for r in scan["inventory"]["resources"]}
    results = []
    for chain in scan["attack_paths"]:
        anchor = _anchor(chain, scan)
        loc = _location(anchor, resources, source) or _location(chain["entry"], resources, source)
        results.append(
            {
                "ruleId": RULE_ID,
                "level": "error",
                "message": {"text": _message(chain, anchor)},
                "locations": [loc] if loc else [],
                "properties": {
                    "rules": [lk["rule_id"] for lk in chain["links"]],
                    "techniques": chain["techniques"],
                    "sources": chain["sources"],
                },
            }
        )
    driver = {
        "name": "cloudthreat-agent",
        "version": __version__,
        "informationUri": "https://github.com/warzazate/cloudthreat-agent",
        "rules": [_rule()],
    }
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }
