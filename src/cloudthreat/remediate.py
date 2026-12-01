"""STRIDE labels and verified Terraform fixes for attack chains (S7b).

A fix removes one Terraform block that carries a link of a chain (role assignment, Key Vault
secret, access policy). It is kept only if a fresh scan of the edited copy no longer finds the
chain. Deterministic: no LLM, the scan decides.
"""

import difflib
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path

from pydantic import BaseModel

from cloudthreat.agent.tools import _block_text, block_header
from cloudthreat.graph.build import build_graph
from cloudthreat.models import AttackChain, Inventory
from cloudthreat.parsers.terraform_hcl import parse_dir
from cloudthreat.paths import find_chains
from cloudthreat.rules import Graph, find_paths

# Microsoft Threat Modeling Tool categories. Taking over an identity = Spoofing + Elevation.
SPOOFING, DISCLOSURE, ELEVATION = "Spoofing", "Information disclosure", "Elevation of privilege"
STRIDE: dict[str, tuple[str, ...]] = {
    "R10": (ELEVATION,),
    "R11": (SPOOFING, ELEVATION),
    "R12": (ELEVATION,),
    "R13": (ELEVATION,),
    "R14": (ELEVATION,),
    "R15": (ELEVATION,),
    "R16": (SPOOFING, ELEVATION),
    "R17": (SPOOFING, ELEVATION),
    "R18": (SPOOFING, ELEVATION),
    "R19": (SPOOFING, ELEVATION),
    "R20": (DISCLOSURE,),
    "R21": (DISCLOSURE,),
    "R22": (SPOOFING, DISCLOSURE),
    "R23": (SPOOFING, ELEVATION),
    "R24": (SPOOFING, ELEVATION),
    "R25": (SPOOFING, ELEVATION),
    "R26": (SPOOFING, ELEVATION),
    "R27": (SPOOFING, ELEVATION),
    "R28": (ELEVATION,),
    "R29": (SPOOFING, ELEVATION),
}
STRIDE_SOURCE = "https://learn.microsoft.com/azure/security/develop/threat-modeling-tool-threats"
MAX_CANDIDATES = 20  # shortcut: one re-scan per candidate; raise if real projects need more


class ComponentThreats(BaseModel):
    node: str
    categories: list[str]
    rules: list[str]


class Fix(BaseModel):
    remove: str  # Terraform address of the block the fix deletes
    file: str
    diff: str
    breaks: list[tuple[str, str]]  # (entry, target) chains no longer found
    chains_left: int


def stride(chains: list[AttackChain]) -> list[ComponentThreats]:
    """Threats per attacked component: the target of each link on a chain."""
    by_node: dict[str, set[str]] = {}
    for c in chains:
        for link in c.links:
            by_node.setdefault(link.target, set()).add(link.rule_id)
    return [
        ComponentThreats(
            node=n,
            categories=sorted({cat for r in rules for cat in STRIDE.get(r, ())}),
            rules=sorted(rules),
        )
        for n, rules in sorted(by_node.items())
    ]


def _carriers(g: Graph, inv: Inventory, chains: list[AttackChain]) -> list[str]:
    """Terraform blocks that carry a step of a chain (edge attribute `via`)."""
    removable = {r.address for r in inv.resources if not r.data}
    out: dict[str, None] = {}
    for c in chains:
        for link in c.links:
            for st in link.steps:
                for _, _, k, d in g.edges(st.src, keys=True, data=True):
                    via = d.get("via")
                    if k.split(":")[0] == st.edge and via in removable:
                        out[str(via)] = None
    return list(out)


def _copy_tf(root: Path, dst: Path) -> None:
    for f in root.rglob("*.tf"):
        if not {".git", ".terraform"} & set(f.relative_to(root).parts):
            target = dst / f.relative_to(root)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(f, target)


def remediate(
    root: Path,
    inv: Inventory,
    g: Graph,
    chains: list[AttackChain],
    parse: Callable[[Path], Inventory] = parse_dir,
) -> list[Fix]:
    """Verified fixes, those that break the most chains first. parse rescans the edited copy
    the way the scan read the original (with --plan: the same plan)."""
    by_address = {r.address: r for r in inv.resources}
    before = {(c.entry, c.target) for c in chains}
    fixes = []
    for address in _carriers(g, inv, chains)[:MAX_CANDIDATES]:
        r = by_address[address]
        rel = Path(r.file)  # relative to the scanned root
        if not r.file or rel.is_absolute():
            continue  # shortcut: blocks outside the root (../ or remote modules) are not edited
        text = (root / rel).read_text(encoding="utf-8")
        block = _block_text(text, block_header(r))
        if block is None:
            continue
        edited = (
            text.replace(block + "\n", "", 1)
            if block + "\n" in text
            else text.replace(block, "", 1)
        )
        with tempfile.TemporaryDirectory() as tmp:
            _copy_tf(root, Path(tmp))
            (Path(tmp) / rel).write_text(edited, encoding="utf-8")
            new_inv = parse(Path(tmp))
        new_g = build_graph(new_inv)
        after = {(c.entry, c.target) for c in find_chains(new_g, find_paths(new_g))}
        broken = sorted(before - after)
        if not broken:
            continue
        diff = "".join(
            difflib.unified_diff(
                text.splitlines(keepends=True),
                edited.splitlines(keepends=True),
                f"a/{rel.as_posix()}",
                f"b/{rel.as_posix()}",
            )
        )
        fixes.append(
            Fix(
                remove=address,
                file=rel.as_posix(),
                diff=diff,
                breaks=broken,
                chains_left=len(after),
            )
        )
    return sorted(fixes, key=lambda f: (-len(f.breaks), f.chains_left, f.remove))
