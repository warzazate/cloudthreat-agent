"""Identity-takeover candidates enumerated by code: a principal whose Azure RBAC roles grant
documented write or action operations on a resource that runs as a managed identity no rule
reaches. Used by the agent's documentation oracle and by the no-LLM reference judge."""

from __future__ import annotations

import re

from cloudthreat.agent.tools import Toolbox
from cloudthreat.graph.build import DATA, covered, grants

# operation-name fragments that suggest code, a job or a request run by the resource itself
# shortcut: name heuristics miss paths hidden in a generic */write (e.g. APIM policies), widen here
TAKEOVER_PATTERNS = {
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


def _letters(op: str) -> str:
    return re.sub(r"[^a-z]", "", op.lower())


def type_ops(tb: Toolbox, rtype: str) -> list[str]:
    """Documented operations of an azurerm type, matched on its name: the compact name first
    (container_app -> containerApps), else every word of 4+ letters (batch_pool ->
    batchAccounts/pools)."""
    # shortcut: name heuristic; a type whose azurerm name differs from Azure's
    # (linux_virtual_machine) gets none: map it explicitly if a case needs it
    name = rtype.removeprefix("azurerm_")
    compact = name.replace("_", "")
    exact = [op for op, _ in tb.docs if compact in _letters(op)]
    words = [w for w in name.split("_") if len(w) >= 4]
    return exact or [op for op, _ in tb.docs if words and all(w in _letters(op) for w in words)]


def granted(tb: Toolbox, src: str, res: str) -> list[str]:
    """Documented operations on res that src's Azure RBAC roles grant."""
    roles = [
        d
        for _, scope, k, d in tb.g.out_edges(src, keys=True, data=True)
        if k.startswith("HAS_ROLE")
        and d.get("assignment") == "azure_rbac"
        and res in {r.address for r in covered(scope, tb.by_address)}
    ]
    return [
        op
        for op in type_ops(tb, tb.by_address[res].type)
        # the docs mix Actions and DataActions: either kind of grant counts
        if any(
            grants(n, d.get("actions", []), d.get("not_actions", []))
            for d in roles
            for n in (op, DATA + op)
        )
    ]


def candidates(tb: Toolbox) -> list[tuple[str, str, str, list[str]]]:
    """(principal, resource, identity, granted operations) for every resource that runs as an
    identity no rule reaches and every principal granted something on it."""
    reached = {lk.target for lk in tb.links}
    holders = sorted(
        {
            u
            for u, _, k, d in tb.g.edges(keys=True, data=True)
            if k.startswith("HAS_ROLE") and d.get("assignment") == "azure_rbac"
        }
    )
    out = []
    for res, ident, k in tb.g.edges(keys=True):
        if k != "RUNS_AS" or ident in reached or res not in tb.by_address:
            continue
        for p in holders:
            if p != ident and (ops := granted(tb, p, res)):
                out.append((p, res, ident, ops))
    return out


def regex_judge(ops: list[str]) -> list[str]:
    """No-LLM reference: the granted operations whose name looks like running something."""
    return [op for op in ops if any(rx.search(op) for rx in TAKEOVER_PATTERNS.values())]
