"""S10 (reduced, no Azure subscription): run the KQL of every escalation rule on a free Azure
Data Explorer cluster against documented events.

Writes KQL for the ADX web UI, one block per command (select a block, Shift+Enter):
- setup.kql: creates AzureActivity, AuditLogs and AzureDiagnostics with the exact schema of the
  Azure-Sentinel sample tables (MIT, Sample Data/Tables/<Table>/metadata.json), then ingests one
  positive event per operation of each rule and near negatives (same operation Failed or Started,
  the documented "Remove ..." activity, SecretList);
- check.kql: runs every rule's KQL and prints PASS or FAIL per rule (own positives all found, no
  negative matched). Nothing here needs a credential: the UI holds the sign-in.

Limit: partly circular, events and rules come from the same Microsoft pages; it proves the KQL
runs on the real column names and types and separates positives from near negatives, not that a
real tenant emits these values.

--drafts FILE (measure_sigma.py --out): accepted LLM drafts are checked too, as rows
"<rule>-<mode>", against the same positives and negatives as the template.

Usage: python scripts/adx_s10.py --sentinel DIR --out DIR [--drafts FILE]
  DIR holds <Table>-metadata.json and <Table>-base-event.json from Azure-Sentinel.
"""

import argparse
import csv
import io
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cloudthreat.detections.catalog import OPERATION_FIELD, SPECS, TABLES
from cloudthreat.detections.sigma import template, verify

MARKER = "CorrelationId"  # column of every table that carries the event id
NOW = datetime(2026, 12, 1, tzinfo=UTC).isoformat()
# near negatives for Entra and Key Vault: documented activity names that are not the attack
# (Entra audit activities reference, Key Vault logging page; read 2026-12-01)
_RM_CRED = "Remove service principal credentials"
_RM_MEMBER = "Remove member from role"
NEAR = {
    "Update application - Certificates and secrets management": _RM_CRED,
    "Add service principal credentials": _RM_CRED,
    "Add member to role": _RM_MEMBER,
    "Add eligible member to role": "Remove eligible member from role",
    "Add app role assignment to service principal": (
        "Remove app role assignment from service principal"
    ),
    "User has elevated their access to User Access Administrator for their Azure Resources": (
        _RM_MEMBER
    ),
    "SecretGet": "SecretList",
    "Add member to group": "Remove member from group",
}
# outcome column per table -> values that are not a success (same operation, not the attack)
STATUS = {"ActivityStatusValue": ("Failed", "Started"), "Result": ("failure", "timeout")}


def events() -> tuple[list[dict[str, Any]], dict[str, list[str]], list[str]]:
    """(events, positives per rule, negative markers). An event: table + column values."""
    out: list[dict[str, Any]] = []
    positives: dict[str, list[str]] = {}
    negatives: list[str] = []
    for rid, spec in SPECS.items():
        table, op_field = spec.table, OPERATION_FIELD[spec.table]
        for i, op in enumerate(spec.operations):
            base = {op_field: op, **dict(spec.extra)}
            pos = f"{rid}-pos-{i}"
            out.append({"table": table, MARKER: pos, **base})
            positives.setdefault(rid, []).append(pos)
            for col in STATUS.keys() & base.keys():  # same operation that did not succeed
                for status in STATUS[col]:
                    neg = f"{rid}-neg-{i}-{status.lower()}"
                    out.append({"table": table, MARKER: neg, **base, col: status})
                    negatives.append(neg)
            if op in NEAR:
                neg = f"{rid}-neg-{i}-near"
                out.append({"table": table, MARKER: neg, **base, op_field: NEAR[op]})
                negatives.append(neg)
    return out, positives, negatives


def _cell(value: Any, kind: str) -> str:
    if kind == "dynamic":
        return json.dumps(value if value not in (None, "") else {})
    if kind == "bool":
        return "true" if value is True or str(value).lower() == "true" else "false"
    return "" if value is None else str(value)


def setup(sentinel: Path, evs: list[dict[str, Any]]) -> str:
    blocks = []
    for table in TABLES.values():
        columns: dict[str, str] = json.loads((sentinel / f"{table}-metadata.json").read_text())[
            "columns"
        ]
        base = json.loads((sentinel / f"{table}-base-event.json").read_text())
        schema = ", ".join(f"['{c}']:{t}" for c, t in columns.items())
        blocks.append(f".create-merge table {table} ({schema})")
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        for ev in (e for e in evs if e["table"] == table):
            row = {**base, "TimeGenerated": NOW, **{k: v for k, v in ev.items() if k != "table"}}
            missing = set(ev) - {"table"} - set(columns)
            if missing:  # schema drift: stop rather than ingest a wrong row
                raise ValueError(f"{table} has no column {missing}")
            writer.writerow([_cell(row.get(c), t) for c, t in columns.items()])
        blocks.append(f".ingest inline into table {table} <|\n{buf.getvalue().rstrip()}")
    return "\n\n".join(blocks) + "\n"


def _quote(s: str) -> str:
    return json.dumps(s)  # a KQL string literal is JSON-compatible for these values


def check(
    positives: dict[str, list[str]],
    negatives: list[str],
    drafts: list[dict[str, Any]] | None = None,
) -> str:
    """drafts: rows of measure_sigma.py; only accepted ones (verifier ok, KQL) are run."""
    queries = []
    for rid in SPECS:
        verdict = verify(template(rid), rid)
        if not (verdict.ok and verdict.kql):
            raise ValueError(f"{rid}: {verdict.errors}")
        queries.append((rid, rid, verdict.kql))
    for d in drafts or []:
        if d.get("ok") and d.get("rule") in SPECS:
            # re-verify: the file is untrusted input, its kql field is not reused as is
            verdict = verify(str(d.get("text") or ""), d["rule"])
            if verdict.ok and verdict.kql:
                queries.append((f"{d['rule']}-{d.get('mode', 'llm')}", d["rule"], verdict.kql))
    want = ", ".join(
        f"{_quote(name)}, {_quote(m)}" for name, rid, _ in queries for m in positives[rid]
    )
    parts = [f"(datatable(Rule:string, Want:string)[{want}] | extend Hit = '')"]
    for name, _, kql in queries:
        parts.append(f"({kql}\n | project Rule = {_quote(name)}, Want = '', Hit = {MARKER})")
    union = ",\n".join(parts)
    neg = ", ".join(_quote(n) for n in negatives)
    return (
        f"let negatives = dynamic([{neg}]);\n"
        f"union\n{union}\n"
        "| summarize Want = make_set_if(Want, Want != ''), Hits = make_set_if(Hit, Hit != '')"
        " by Rule\n"
        "| extend Missing = set_difference(Want, Hits),"
        " FalseHits = set_intersect(Hits, negatives)\n"
        "| extend Verdict = iff(array_length(Missing) == 0 and array_length(FalseHits) == 0,"
        " 'PASS', 'FAIL')\n"
        "| project Rule, Verdict, Missing, FalseHits\n"
        "| order by Rule asc\n"
    )


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--sentinel", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--drafts", type=Path, help="measure_sigma.py --out file")
    a = p.parse_args()
    evs, positives, negatives = events()
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "setup.kql").write_text(setup(a.sentinel, evs))
    drafts = json.loads(a.drafts.read_text()) if a.drafts else []
    (a.out / "check.kql").write_text(check(positives, negatives, drafts))
    print(f"{len(evs)} events ({len(negatives)} negatives), {len(positives)} rules -> {a.out}")


if __name__ == "__main__":
    main()
