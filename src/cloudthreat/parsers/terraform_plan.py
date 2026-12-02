"""--plan (hybrid): instances and resolved values from a Terraform plan, references from the HCL
parser. The plan is a file the user provides: `terraform show -json` output, or the JSON lines
of `terraform test -json -verbose` (event test_plan; mocked providers, no Azure access). This
module runs no terraform binary and needs no credential.

What the plan adds: one resource per instance (count, for_each), role assignment principal /
role / scope and identity blocks once Terraform resolved them, resources of remote modules.
What it lacks (a mocked plan has no `configuration`): references, kept from the HCL parser and
re-pointed from a block to all its instances.
shortcut: the `configuration` of a real plan is not read, so references inside remote modules
stay unknown; read it if remote modules matter."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from cloudthreat.models import Inventory, Resource
from cloudthreat.parsers.terraform_hcl import ASSIGNMENT_TYPES, build_inventory, read_resources

# Entra object IDs, known once the object exists (plan made after apply): scope detections
IDS = {
    "azuread_application": ("object_id", "client_id"),
    "azuread_service_principal": ("object_id", "client_id"),
}
INDEX = re.compile(r"\[[^\]]*\]")  # instance keys: ["admin"], [0]
REMOTE = re.compile(r"^(\S+): remote module source ")


def block_of(address: str) -> str:
    """Block address of an instance: module.a[0].x.y["k"] -> module.a.x.y."""
    return INDEX.sub("", address)


def load_plan(path: Path) -> dict[str, Any]:
    """The plan inside a `terraform show -json` file or a `terraform test -json` stream."""
    text = path.read_text(encoding="utf-8")
    try:
        doc = json.loads(text)
        if isinstance(doc, dict) and "resource_changes" in doc:
            return doc
    except json.JSONDecodeError:
        pass  # JSON lines: one event per line
    for line in text.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and event.get("type") == "test_plan":
            return dict(event["test_plan"])
    raise ValueError(f"{path}: neither a plan (resource_changes) nor a test_plan event")


def _known(change: dict[str, Any], rtype: str) -> dict[str, Any]:
    """Values Terraform resolved, for the attributes the graph reads only. Like the HCL
    parser, nothing else is copied: plan values may hold secrets, and the scan prints them."""
    after = (change.get("change") or {}).get("after") or {}
    unknown = (change.get("change") or {}).get("after_unknown") or {}
    sensitive = (change.get("change") or {}).get("after_sensitive") or {}
    keys = ["identity", *IDS.get(rtype, ())]
    if rtype in ASSIGNMENT_TYPES:
        _, principal, roles, scope = ASSIGNMENT_TYPES[rtype]
        keys += [principal, *roles, *([scope] if scope else [])]
    return {
        k: after[k]
        for k in keys
        if after.get(k) is not None and unknown.get(k) is not True and sensitive.get(k) is not True
    }


def apply_plan(
    resources: list[Resource], unresolved: list[str], plan: dict[str, Any]
) -> tuple[list[Resource], list[str]]:
    """HCL resources with the plan's instances and values. A block absent from the plan is kept
    as parsed (count = 0, or a plan older than the code), with a warning."""
    changes = [
        c
        for c in plan.get("resource_changes", [])
        if c.get("mode") == "managed" and (c.get("change") or {}).get("actions") != ["delete"]
    ]
    by_block: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for c in changes:
        by_block[block_of(c["address"])].append(c)
    instances = {b: [c["address"] for c in cs] for b, cs in by_block.items()}
    remote = [m[1] for u in unresolved if (m := REMOTE.match(u))]

    def retarget(refs: dict[str, list[str]]) -> dict[str, list[str]]:
        return {
            attr: list(dict.fromkeys(i for a in addrs for i in instances.get(block_of(a), [a])))
            for attr, addrs in refs.items()
        }

    out: list[Resource] = []
    templates: dict[str, Resource] = {}
    notes = []
    for r in resources:
        block = block_of(r.address)
        if r.data or block not in by_block:
            if not r.data:
                notes.append(f"plan: {r.address} is not in the plan, kept as parsed")
            out.append(r.model_copy(update={"refs": retarget(r.refs)}))
        templates.setdefault(block, r)
    hcl = {r.address: r for r in resources}
    for block, cs in by_block.items():
        template = templates.get(block)
        if template is None and not any(block.startswith(m + ".") for m in remote):
            # root or local module block missing from the code: the plan is stale, the code wins
            notes.append(f"plan: {block} is in the plan but not in the code, ignored")
            continue
        for c in cs:
            base = hcl.get(c["address"], template)
            known = _known(c, c["type"])
            if base is None:  # inside a remote module: values only, references unknown
                notes.append(f"plan: {c['address']} read from the plan only, references unknown")
                out.append(
                    Resource(
                        address=c["address"],
                        type=c["type"],
                        name=c["name"],
                        file="",
                        attributes=known,
                    )
                )
            else:
                out.append(
                    base.model_copy(
                        update={
                            "address": c["address"],
                            "attributes": {**base.attributes, **known},
                            "refs": retarget(base.refs),
                        }
                    )
                )
    covered = {(block_of(c["address"]), k) for c in changes for k in _known(c, c["type"])}
    kept = []
    for u in unresolved:
        if (m := REMOTE.match(u)) and any(b.startswith(m[1] + ".") for b in by_block):
            continue  # its resources now come from the plan
        left = u.split(": ", 1)[0]
        address, _, attr = left.rpartition(".")
        if (block_of(address), attr) not in covered:
            kept.append(u)
    return out, kept + notes


def parse_with_plan(path: Path, plan_file: Path) -> Inventory:
    """parse_dir(path) completed by the plan in plan_file."""
    return build_inventory(*apply_plan(*read_resources(path), load_plan(plan_file)))
