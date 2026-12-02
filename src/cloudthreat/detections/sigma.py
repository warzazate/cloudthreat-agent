"""Sigma rules for escalation links: a template per rule (no LLM), a verifier, KQL conversion.

The verifier does not trust its input (it will check LLM drafts): size bound, safe YAML through
pySigma, fields from the target table schema, operations from the sourced catalogue, ATT&CK tags
of the escalation rule. Conversion: KustoBackend + azure_monitor_pipeline(query_table=...).
"""

import re
import uuid
from dataclasses import dataclass, field
from typing import Any

import yaml
from sigma.backends.kusto.kusto import KustoBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.pipelines.azuremonitor.azuremonitor import azure_monitor_pipeline
from sigma.pipelines.azuremonitor.tables import AZURE_MONITOR_TABLES
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule

from cloudthreat.detections.catalog import ACTIVITY, OPERATION_FIELD, SPECS, TABLES
from cloudthreat.graph.build import BUILTIN_ROLES
from cloudthreat.models import AttackChain, Inventory
from cloudthreat.rules import RULES

MAX_YAML = 20_000  # characters; a Sigma rule is far smaller
NAMESPACE = uuid.UUID("5f0c7a52-8c1e-4b8a-9d3e-6a1d2b7c9e10")  # stable rule ids, uuid5(rule id)
TECHNIQUE = re.compile(r"t\d{4}(\.\d{3})?")
_RULES = {r.id: r for r in RULES}
GUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.IGNORECASE)
# adding a credential to an application / service principal: AuditLogs names it in
# TargetResources (id = object ID), so a rule can watch only the apps on an attack path
APP_CREDENTIAL = ("R11", "R16", "R17")


def known_operations() -> dict[str, set[str]]:
    """Lower-case operation values accepted per table: the catalogue, plus for AzureActivity
    every concrete action of a built-in role (Microsoft docs)."""
    known: dict[str, set[str]] = {t: set() for t in TABLES.values()}
    for spec in SPECS.values():
        known[spec.table] |= {o.lower() for o in spec.operations}
    for actions, _ in BUILTIN_ROLES.values():
        known["AzureActivity"] |= {a.lower() for a in actions if "*" not in a}
    return known


def template(rule_id: str) -> str:
    """Sigma YAML for one escalation rule, from the catalogue only."""
    rule, spec = _RULES[rule_id], SPECS[rule_id]
    selection: dict[str, Any] = {OPERATION_FIELD[spec.table]: list(spec.operations)}
    selection |= dict(spec.extra)
    doc: dict[str, Any] = {
        "title": f"{rule_id}: {rule.title}"[:256],
        "id": str(uuid.uuid5(NAMESPACE, rule_id)),
        "status": "experimental",
        "description": f"Use of escalation link {rule_id} ({rule.title})."
        + (f" Needs: {spec.note}." if spec.note else ""),
        # same page with or without the /en-us/ locale: keep one
        "references": list(
            dict.fromkeys(u.replace("/en-us/", "/") for u in [*spec.sources, *rule.sources])
        ),
        "author": "cloudthreat-agent",
        "tags": [f"attack.{t.lower()}" for t in rule.techniques],
        "logsource": {"product": "azure", "service": spec.service},
        "detection": {"selection": selection, "condition": "selection"},
        "falsepositives": ["Legitimate administration by the principal"],
        "level": "high",
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)


def scoped_template(rule_id: str, ids: list[str]) -> str:
    """template(rule_id) firing only when TargetResources holds one of ids."""
    doc = yaml.safe_load(template(rule_id))
    doc["id"] = str(uuid.uuid5(NAMESPACE, "|".join([rule_id, *ids])))
    doc["description"] += f" Scoped to the objects on an attack path: {', '.join(ids)}."
    doc["detection"]["selection"]["TargetResources|contains"] = ids
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)


def scoped_detections(chains: list[AttackChain], inv: Inventory) -> list[dict[str, Any]]:
    """One scoped rule per application credential link of a chain whose object IDs are known
    (scan --plan after apply). Before deployment the IDs do not exist: none is returned and the
    generic rule (cloudthreat sigma) applies."""
    res = {r.address: r for r in inv.resources}
    out, seen = [], set()
    for chain in chains:
        for link in chain.links:
            key = (link.rule_id, link.target)
            sp = res.get(link.target)  # None for TENANT_APPS: any application, no scope
            if link.rule_id not in APP_CREDENTIAL or sp is None or key in seen:
                continue
            seen.add(key)
            addrs = [sp.address, *sp.refs.get("client_id", []), *sp.refs.get("application_id", [])]
            ids = sorted(
                {
                    v.lower()
                    for a in addrs
                    if a in res
                    for k in ("object_id", "client_id")
                    if isinstance(v := res[a].attributes.get(k), str) and GUID.fullmatch(v)
                }
            )
            if not ids:
                continue
            text = scoped_template(link.rule_id, ids)
            verdict = verify(text, link.rule_id)
            if not verdict.ok:  # a GUID list cannot break a valid template; never ship one
                raise ValueError(f"scoped {link.rule_id} rule rejected: {verdict.errors}")
            out.append(
                {
                    "rule_id": link.rule_id,
                    "target": sp.address,
                    "ids": ids,
                    "sigma": text,
                    "kql": verdict.kql,
                }
            )
    return out


def _kql(rule: SigmaRule, table: str) -> str:
    pipeline = azure_monitor_pipeline(query_table=table)
    backend = KustoBackend(pipeline)  # type: ignore[no-untyped-call]  # untyped upstream
    return "\n".join(backend.convert(SigmaCollection([rule])))


def hypothesis_rule(principal: str, identity: str, operation: str) -> tuple[str, str]:
    """(Sigma YAML, KQL) watching the operation the LLM judge picked (scan --judge). Same shape
    as template(), but an unverified hypothesis: no sourced rule backs it, a human must check
    the operation and source it before deploying."""
    # control-plane operations only: the caller skips DataActions (not in AzureActivity)
    doc: dict[str, Any] = {
        "title": f"Hypothesis: {principal} acts as {identity}"[:256],
        "id": str(uuid.uuid5(NAMESPACE, f"{principal}|{identity}|{operation}")),
        "status": "experimental",
        "description": f"UNVERIFIED LLM hypothesis: {principal} may act as {identity} through "
        f"{operation}. Not a sourced rule: check the operation before deploying.",
        "references": [ACTIVITY],
        "author": "cloudthreat-agent (LLM judge)",
        "logsource": {"product": "azure", "service": "activitylogs"},
        "detection": {
            "selection": {"OperationNameValue": [operation], "ActivityStatusValue": "Succeeded"},
            "condition": "selection",
        },
        "falsepositives": ["Legitimate administration by the principal"],
        "level": "medium",
    }
    text = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)
    return text, _kql(SigmaRule.from_yaml(text), "AzureActivity")


@dataclass
class Verdict:
    rule_id: str
    ok: bool = False
    errors: list[str] = field(default_factory=list)
    table: str | None = None
    kql: str | None = None


def _items(det: SigmaDetection | SigmaDetectionItem) -> list[SigmaDetectionItem]:
    if isinstance(det, SigmaDetectionItem):
        return [det]
    return [i for d in det.detection_items for i in _items(d)]


def _value(v: Any) -> str:
    return str(v.to_plain() if hasattr(v, "to_plain") else v)


def verify(text: str, rule_id: str) -> Verdict:
    """Is text a Sigma rule that detects the use of rule_id, and convertible to KQL?"""
    out = Verdict(rule_id)
    if len(text) > MAX_YAML:
        out.errors.append(f"longer than {MAX_YAML} characters")
        return out
    try:
        rules = SigmaCollection.from_yaml(text).rules
    except (SigmaError, yaml.YAMLError, TypeError, ValueError, AttributeError) as e:
        out.errors.append(f"not a valid Sigma rule: {e}")
        return out
    if len(rules) != 1 or not isinstance(rules[0], SigmaRule):
        out.errors.append("expected exactly one Sigma rule")
        return out
    rule = rules[0]
    service = rule.logsource.service or ""
    out.table = TABLES.get(service)
    if rule.logsource.product != "azure" or out.table is None:
        out.errors.append(f"logsource must be product azure, service one of {sorted(TABLES)}")
        return out
    schema = AZURE_MONITOR_TABLES[out.table]
    op_field, known = OPERATION_FIELD[out.table], known_operations()[out.table]
    expected = {o.lower() for o in SPECS[rule_id].operations}
    seen: set[str] = set()
    for det in rule.detection.detections.values():
        for item in _items(det):
            if item.field is None:
                out.errors.append("keyword (field-less) search: name the field")
            elif item.field not in schema:
                out.errors.append(f"field {item.field!r} is not a column of {out.table}")
            elif item.field == op_field:
                for v in item.value:
                    op = _value(v).lower()
                    if op not in known:
                        out.errors.append(f"unknown operation {_value(v)!r} for {out.table}")
                    seen.add(op)
    if not seen & expected:
        out.errors.append(f"no {op_field} condition on an operation of {rule_id}")
    tags = {f"{t.namespace}.{t.name}".lower() for t in rule.tags}
    wanted = {f"attack.{t.lower()}" for t in _RULES[rule_id].techniques}
    if not tags & wanted:
        out.errors.append(f"tags must include one of {sorted(wanted)}")
    bad = [t for t in tags if t.startswith("attack.t") and not TECHNIQUE.fullmatch(t[7:])]
    if bad:
        out.errors.append(f"malformed ATT&CK tags {sorted(bad)}")
    try:
        out.kql = _kql(rule, out.table)
    except Exception as e:  # untrusted draft: any converter failure is a rejection, not a crash
        out.errors.append(f"pySigma conversion failed: {type(e).__name__}: {e}")
    out.ok = not out.errors
    return out
