"""Chain escalation links (rules.py) into attack paths from an entry point to a crown jewel (S5).

An entry point is a node no escalation link reaches: an identity the attacker must already
hold. A crown jewel is a Key Vault, a storage account, a subscription, Global Administrator
or the Azure root scope. Each link keeps its own sources; chaining adds none."""

from __future__ import annotations

from itertools import islice

import networkx as nx

from cloudthreat.models import AttackChain, AttackPath, Finding, PathStep, Severity
from cloudthreat.rules import AZURE_ROOT, GLOBAL_ADMIN, GRAPH_ROLE_MANAGEMENT, RULES, Graph

JEWEL_TYPES = {"azurerm_key_vault", "azurerm_storage_account", "azurerm_subscription"}
MAX_LINKS = 8  # shortcut: longer chains are ignored; raise if real paths get cut
MAX_COUNTED = 1000  # alternatives are counted up to this bound


def _implied_links() -> list[AttackPath]:
    """Links between capability nodes: holding Global Administrator allows R13; holding
    RoleManagement.ReadWrite.Directory (gained through R15) allows R14."""
    by_id = {r.id: r for r in RULES}
    out = []
    for rule_id, src, dst in [
        ("R14", GRAPH_ROLE_MANAGEMENT, GLOBAL_ADMIN),
        ("R13", GLOBAL_ADMIN, AZURE_ROOT),
    ]:
        r = by_id[rule_id]
        step = PathStep(src=src, dst=dst, edge="IMPLIED", detail=r.title)
        out.append(
            AttackPath(
                rule_id=r.id,
                title=r.title,
                entry=src,
                target=dst,
                steps=[step],
                techniques=list(r.techniques),
                sources=list(r.sources),
            )
        )
    return out


def _is_jewel(g: Graph, node: str) -> bool:
    return node in (GLOBAL_ADMIN, AZURE_ROOT) or g.nodes.get(node, {}).get("type") in JEWEL_TYPES


def _unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def with_implied(links: list[AttackPath]) -> list[AttackPath]:
    """links plus the implied links (R14, R13) from capabilities some link reaches."""
    reached, implied = {link.target for link in links}, []
    for i in _implied_links():  # ordered so that R14 (reaches Global Admin) precedes R13
        if i.entry in reached:
            implied.append(i)
            reached.add(i.target)
    return links + implied


def find_chains(g: Graph, links: list[AttackPath]) -> list[AttackChain]:
    esc: nx.DiGraph[str] = nx.DiGraph()
    for link in with_implied(links):
        u, v = link.entry, link.target
        if u == v:
            continue
        best = esc.get_edge_data(u, v)
        if best is None or len(link.steps) < len(best["link"].steps):  # fewest graph steps
            esc.add_edge(u, v, link=link)
    chains = []
    # entries: every node of a strongly connected component nothing outside reaches,
    # so a cycle (e.g. VM <-> runbook identity) still yields chains
    scc = nx.condensation(esc)
    entries = sorted(n for c in scc if scc.in_degree(c) == 0 for n in scc.nodes[c]["members"])
    for entry in entries:
        for jewel in sorted(j for j in nx.descendants(esc, entry) if _is_jewel(g, j)):
            found = list(
                islice(nx.all_simple_paths(esc, entry, jewel, cutoff=MAX_LINKS), MAX_COUNTED)
            )
            if not found:
                continue
            nodes = min(found, key=lambda p: (len(p), p))
            chain = [esc.edges[a, b]["link"] for a, b in zip(nodes, nodes[1:], strict=False)]
            chains.append(
                AttackChain(
                    entry=entry,
                    target=jewel,
                    links=chain,
                    techniques=_unique([t for link in chain for t in link.techniques]),
                    sources=_unique([s for link in chain for s in link.sources]),
                    alternatives=len(found) - 1,
                )
            )
    return chains


SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.UNKNOWN]


def prioritize(findings: list[Finding], chains: list[AttackChain]) -> list[Finding]:
    """Findings on a node of an attack path first, then by severity (decision of 2026-11-30:
    Checkov has no severity without a Prisma Cloud key)."""
    on_path = {s for c in chains for link in c.links for st in link.steps for s in (st.src, st.dst)}
    marked = [f.model_copy(update={"on_attack_path": f.node_id in on_path}) for f in findings]
    return sorted(marked, key=lambda f: (not f.on_attack_path, SEVERITY_ORDER.index(f.severity)))
