"""Markdown report of a scan: attack chains, fixes, findings on the paths, agent output.

Addresses, attributes and LLM text are untrusted (they come from the Terraform under review and
from the model): every such string is escaped, so a report shown on GitHub cannot carry a link,
an image or HTML that the scanned code chose.
"""

import json
import re
from typing import Any

MAX_ITEMS = 20  # findings, warnings, journal entries listed at most
_SPECIAL = re.compile(r"([\\`*_{}\[\]()<>#+!|~])")


def _text(value: Any) -> str:
    """Untrusted text on one line, Markdown and HTML neutralised."""
    return _SPECIAL.sub(r"\\\1", " ".join(str(value).split()))


def _code(value: Any) -> str:
    return "`" + " ".join(str(value).split()).replace("`", "'") + "`"


def _fence(text: str, lang: str = "") -> str:
    """Fenced block longer than any backtick run inside, so the text cannot close it."""
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{lang}\n{text.rstrip()}\n{fence}"


def _more(items: list[Any]) -> str:
    return f"\n_… {len(items) - MAX_ITEMS} more in the JSON._\n" if len(items) > MAX_ITEMS else ""


def _chains(scan: dict[str, Any]) -> list[str]:
    out = ["## Attack paths", ""]
    if not scan["attack_paths"]:
        return [*out, "No verified attack path.", ""]
    fixes = scan.get("remediations", [])
    for n, chain in enumerate(scan["attack_paths"], 1):
        out += [f"### {n}. {_code(chain['entry'])} → {_code(chain['target'])}", ""]
        out += ["| # | Rule | From | To | Through | ATT&CK |", "|---|---|---|---|---|---|"]
        for i, link in enumerate(chain["links"], 1):
            through = ", ".join(
                _text(s["edge"] + (f" ({s['detail']})" if s.get("detail") else ""))
                for s in link["steps"]
            )
            out.append(
                f"| {i} | {link['rule_id']} {_text(link['title'])} | {_code(link['entry'])} "
                f"| {_code(link['target'])} | {through} | {', '.join(link['techniques'])} |"
            )
        if chain.get("alternatives"):
            out += ["", f"{chain['alternatives']} other chain(s) join the same two points."]
        pair = [chain["entry"], chain["target"]]
        fix = next((f for f in fixes if pair in f["breaks"]), None)
        if fix:
            out += [
                "",
                f"**Verified fix:** remove {_code(fix['remove'])} in {_code(fix['file'])} "
                f"(breaks {len(fix['breaks'])} chain(s), {fix['chains_left']} left).",
                "",
                _fence(fix["diff"], "diff"),
            ]
        out.append("")
    return out


def _stride(scan: dict[str, Any]) -> list[str]:
    rows = scan.get("stride", [])
    if not rows:
        return []
    out = ["## STRIDE", "", "| Component | Threats | Rules |", "|---|---|---|"]
    out += [
        f"| {_code(t['node'])} | {', '.join(t['categories'])} | {', '.join(t['rules'])} |"
        for t in rows
    ]
    return [*out, ""]


def _findings(scan: dict[str, Any]) -> list[str]:
    on_path = [f for f in scan.get("findings", []) if f.get("on_attack_path")]
    if not on_path:
        return []
    out = ["## Scanner findings on attack paths", ""]
    out += ["| Severity | Scanner | Rule | Resource | Message |", "|---|---|---|---|---|"]
    out += [
        f"| {f['severity']} | {f['scanner']} | {_text(f['rule_id'])} | {_code(f['node_id'])} "
        f"| {_text(f['message'])} |"
        for f in on_path[:MAX_ITEMS]
    ]
    return [*out, _more(on_path)]


def _agent(scan: dict[str, Any]) -> list[str]:
    a = scan.get("agent")
    if not a:
        return []
    out = [
        "## LLM agent",
        "",
        f"Model {_code(a['model'])}, {a['turns']} turn(s), {a['seconds']:.0f} s, "
        f"stopped: {_text(a['stopped'])}, final answer: {_text(a.get('final', 'none'))}.",
        f"Verified paths: {len(a['verified_paths'])} ({a['new_verified_paths']} new), "
        f"rejected proposals: {len(a['rejected'])}.",
        "",
    ]
    if a["hypotheses"]:
        out += ["**Hypotheses: NOT verified.** Rule candidates for a human to source.", ""]
        for h in a["hypotheses"]:
            hops = [h["hops"][0]["src"], *(x["dst"] for x in h["hops"])] if h["hops"] else []
            out.append(f"- {' → '.join(_code(x) for x in hops)}: {_text(h['reason'])}")
        out.append("")
    if a["journal"]:
        out += ["### Tool calls", "", "| Turn | Tool | Arguments |", "|---|---|---|"]
        out += [
            f"| {c['turn']} | {_text(c['tool'])} | {_code(json.dumps(c['arguments'])[:200])} |"
            for c in a["journal"][:MAX_ITEMS]
        ]
        out.append(_more(a["journal"]))
    return out


def _judge(scan: dict[str, Any]) -> list[str]:
    j = scan.get("judge")
    if not j:
        return []
    out = [
        "## LLM judge",
        "",
        f"Model {_code(j['model'])}. **Hypotheses: NOT verified.** Each comes with a Sigma rule "
        "(in the JSON) to review and source before deploying.",
        "",
    ]
    out += [
        f"- {_code(h['principal'])} → {_code(h['identity'])} via {_code(h['operation'])}"
        + (f" ({_text(h['note'])})" if h.get("note") else "")
        for h in j["hits"]
    ] or ["No hit."]
    return out + [""]


def to_markdown(scan: dict[str, Any]) -> str:
    inv = scan["inventory"]
    on_path = sum(1 for f in scan.get("findings", []) if f.get("on_attack_path"))
    out = [
        "# cloudthreat report",
        "",
        f"- Verified attack paths: **{len(scan['attack_paths'])}**",
        f"- Escalation links: {len(scan.get('escalation_links', []))}",
        f"- Verified fixes: {len(scan.get('remediations', []))}",
        f"- Scanner findings: {len(scan.get('findings', []))} ({on_path} on an attack path)",
        f"- Resources: {len(inv['resources'])}, identities: {len(inv['identities'])}, "
        f"unresolved expressions: {len(inv['unresolved'])}",
        "",
    ]
    out += _chains(scan) + _stride(scan) + _findings(scan) + _agent(scan) + _judge(scan)
    warnings = scan.get("warnings", [])
    if warnings:
        out += ["## Warnings", ""] + [f"- {_text(w)}" for w in warnings[:MAX_ITEMS]]
        out.append(_more(warnings))
    return "\n".join(out).rstrip() + "\n"
