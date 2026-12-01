"""Sigma drafts written by the LLM, kept only if the verifier accepts them (S9 step 3).

The model writes; verify() decides. One repair round: the verifier errors go back to the
model once. Two modes: "guided" gives the catalogue operations (what does the model add?),
"blind" does not (what does the model know?). The draft is untrusted text: only parsed by
pySigma through verify(), never executed.
"""

import re
import time
from dataclasses import dataclass, field
from typing import Any

import yaml

from cloudthreat.agent.loop import ChatFn
from cloudthreat.detections.catalog import OPERATION_FIELD, SPECS, TABLES
from cloudthreat.detections.sigma import Verdict, template, verify
from cloudthreat.rules import RULES

_RULES = {r.id: r for r in RULES}
FENCE = re.compile(r"```(?:ya?ml)?\s*\n(.*?)```", re.S)

SYSTEM = """You write Sigma detection rules for Azure. Answer with exactly one Sigma rule in a
```yaml block, nothing else. Use logsource product: azure and one service among:
activitylogs (table AzureActivity, operation field OperationNameValue),
auditlogs (table AuditLogs, operation field OperationName),
keyvault (table AzureDiagnostics, operation field OperationName).
Field names must be columns of that table. Tag the ATT&CK techniques as attack.tNNNN[.NNN].
Add filters, false positives and a level only when they make the rule more precise."""


def _prompt(rule_id: str, guided: bool) -> str:
    rule, spec = _RULES[rule_id], SPECS[rule_id]
    lines = [
        f"Escalation link {rule_id}: {rule.title}.",
        f"ATT&CK techniques: {', '.join(rule.techniques)}.",
        "Write a Sigma rule that detects an attacker using this link in Azure logs.",
    ]
    if guided:
        field_name = OPERATION_FIELD[spec.table]
        lines += [
            f"Log source: service {spec.service} (table {spec.table}).",
            f"Operations ({field_name}, any one): {'; '.join(spec.operations)}.",
        ]
        if spec.extra:
            lines.append("Conditions: " + "; ".join(f"{k} = {v}" for k, v in spec.extra))
        if spec.note:
            lines.append(f"Prerequisite: {spec.note}.")
    return "\n".join(lines)


def _yaml(content: str) -> str:
    content = content.rsplit("</think>", 1)[-1]  # reasoning models: drafts in the thinking
    m = FENCE.search(content)
    return (m.group(1) if m else content).strip() + "\n"


@dataclass
class Draft:
    rule_id: str
    mode: str  # guided | blind
    attempts: int = 0
    seconds: float = 0.0
    verdict: Verdict | None = None
    first_errors: list[str] = field(default_factory=list)
    text: str = ""


def draft(rule_id: str, chat: ChatFn, guided: bool) -> Draft:
    out = Draft(rule_id, "guided" if guided else "blind")
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": _prompt(rule_id, guided)},
    ]
    start = time.monotonic()
    for attempt in (1, 2):
        out.attempts = attempt
        try:
            reply = chat(messages, None, None)
        except Exception as e:  # the LLM is optional: record and stop
            out.first_errors = out.first_errors or [f"LLM error: {e}"]
            break
        out.text = _yaml(str(reply.get("content") or ""))
        out.verdict = verify(out.text, rule_id)
        if out.verdict.ok:
            break
        if attempt == 1:
            out.first_errors = list(out.verdict.errors)
            messages += [
                {"role": "assistant", "content": reply.get("content") or ""},
                {
                    "role": "user",
                    "content": "The verifier rejected the rule:\n- "
                    + "\n- ".join(out.verdict.errors)
                    + "\nAnswer with the corrected rule only.",
                },
            ]
    out.seconds = round(time.monotonic() - start, 1)
    return out


def compare(d: Draft) -> dict[str, Any]:
    """What an accepted draft adds to the template: extra selections, filters, fields."""
    if d.verdict is None or not d.verdict.ok:
        return {}
    mine, base = yaml.safe_load(d.text), yaml.safe_load(template(d.rule_id))
    det, base_det = mine.get("detection", {}), base["detection"]

    def fields(detection: dict[str, Any]) -> set[str]:
        out: set[str] = set()
        for name, body in detection.items():
            items = body if isinstance(body, list) else [body]
            for item in items:
                if name != "condition" and isinstance(item, dict):
                    out |= {k.split("|")[0] for k in item}
        return out

    spec = SPECS[d.rule_id]
    expected = {o.lower() for o in spec.operations}
    ops = {
        str(v).lower()
        for body in det.values()
        if isinstance(body, dict)
        for k, vals in body.items()
        if k.split("|")[0] == OPERATION_FIELD[TABLES[mine["logsource"]["service"]]]
        for v in (vals if isinstance(vals, list) else [vals])
    }
    return {
        "same_table": d.verdict.table == spec.table,
        "operations_of_rule": sorted(ops & expected),
        "operations_missed": sorted(expected - ops),
        "operations_extra": sorted(ops - expected),
        "fields_added": sorted(fields(det) - fields(base_det)),
        "condition": det.get("condition"),
        "level": mine.get("level"),
        "falsepositives": mine.get("falsepositives"),
    }
