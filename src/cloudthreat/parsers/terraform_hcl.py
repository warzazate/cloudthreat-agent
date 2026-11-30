"""Read one Terraform directory into an Inventory. Static: no terraform binary, no cloud access."""

import re
from pathlib import Path
from typing import Any

import hcl2

from cloudthreat.models import (
    AssignmentKind,
    Identity,
    IdentityKind,
    Inventory,
    Resource,
    RoleAssignment,
)

# type.name or data.type.name. Types contain "_" (provider prefix): excludes var./local./module.
REF = re.compile(r"(?<![\w.-])(data\.)?([a-z][a-z0-9]*_[a-z0-9_]+)\.([A-Za-z_][\w-]*)")
# app_role_ids["RoleManagement.ReadWrite.Directory"]: the permission name is what matters
APP_ROLE = re.compile(r'app_role_ids\["([^"]+)"\]')

IDENTITY_TYPES = {
    "azuread_user": IdentityKind.USER,
    "azuread_group": IdentityKind.GROUP,
    "azuread_service_principal": IdentityKind.SERVICE_PRINCIPAL,
    "azurerm_user_assigned_identity": IdentityKind.USER_ASSIGNED,
}

# type -> (kind, principal attribute, role attributes, scope attribute; None = whole directory)
ASSIGNMENT_TYPES: dict[str, tuple[AssignmentKind, str, tuple[str, ...], str | None]] = {
    "azurerm_role_assignment": (
        AssignmentKind.AZURE_RBAC,
        "principal_id",
        ("role_definition_name", "role_definition_id"),
        "scope",
    ),
    "azuread_directory_role_member": (
        AssignmentKind.ENTRA_ROLE,
        "member_object_id",
        ("role_object_id",),
        None,
    ),
    "azuread_directory_role_assignment": (
        AssignmentKind.ENTRA_ROLE,
        "principal_object_id",
        ("role_id",),
        "directory_scope_id",
    ),
    "azuread_app_role_assignment": (
        AssignmentKind.APP_ROLE,
        "principal_object_id",
        ("app_role_id",),
        "resource_object_id",
    ),
}


def _clean(value: Any) -> Any:
    """Undo python-hcl2 8.x quoting: literal strings and keys come wrapped in double quotes."""
    if isinstance(value, str):
        return value[1:-1] if len(value) >= 2 and value[0] == value[-1] == '"' else value
    if isinstance(value, list):
        return [_clean(v) for v in value]
    if isinstance(value, dict):
        return {k.strip('"'): _clean(v) for k, v in value.items() if k != "__is_block__"}
    return value


def find_refs(value: Any) -> list[str]:
    """Addresses referenced by expressions (${...}) anywhere inside value; ordered, unique."""
    if isinstance(value, str):
        if "${" not in value:
            return []
        return list(dict.fromkeys(f"{d}{t}.{n}" for d, t, n in REF.findall(value)))
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        return list(dict.fromkeys(a for v in value for a in find_refs(v)))
    return []


def parse_dir(path: Path) -> Inventory:
    """Parse every *.tf file of one directory (one Terraform module, not recursive)."""
    raw: list[tuple[bool, str, str, str, dict[str, Any]]] = []
    for f in sorted(path.glob("*.tf")):
        try:
            with f.open(encoding="utf-8") as fh:
                doc = hcl2.load(fh)
        except Exception as e:
            raise ValueError(f"{f}: cannot parse HCL: {e}") from e
        for block_kind in ("resource", "data"):
            for block in doc.get(block_kind, []):
                for rtype, named in block.items():
                    for name, body in named.items():
                        rtype, name = rtype.strip('"'), name.strip('"')
                        raw.append((block_kind == "data", rtype, name, f.name, _clean(body)))

    addresses = {("data." if d else "") + f"{t}.{n}" for d, t, n, _, _ in raw}
    resources: list[Resource] = []
    unresolved: list[str] = []
    for is_data, rtype, name, fname, body in raw:
        address = ("data." if is_data else "") + f"{rtype}.{name}"
        refs: dict[str, list[str]] = {}
        for attr, val in body.items():
            found = find_refs(val)
            unresolved += [f"{address}.{attr}: {a}" for a in found if a not in addresses]
            if known := [a for a in found if a in addresses]:
                refs[attr] = known
        resources.append(
            Resource(
                address=address,
                type=rtype,
                name=name,
                data=is_data,
                file=fname,
                attributes=body,
                refs=refs,
            )
        )

    identities = _identities(resources)
    by_address = {i.address: i for i in identities}
    assignments = [
        _assignment(r, by_address, unresolved) for r in resources if r.type in ASSIGNMENT_TYPES
    ]
    return Inventory(
        resources=resources,
        identities=identities,
        role_assignments=assignments,
        unresolved=unresolved,
    )


def _identities(resources: list[Resource]) -> list[Identity]:
    identities = {
        r.address: Identity(address=r.address, kind=IDENTITY_TYPES[r.type])
        for r in resources
        if r.type in IDENTITY_TYPES
    }
    for r in resources:
        blocks = r.attributes.get("identity")
        if not isinstance(blocks, list):
            continue
        if any("SystemAssigned" in str(b.get("type", "")) for b in blocks if isinstance(b, dict)):
            sys_address = f"{r.address}.identity"
            identities[sys_address] = Identity(
                address=sys_address, kind=IdentityKind.SYSTEM_ASSIGNED, attached_to=[r.address]
            )
        for uai in r.refs.get("identity", []):
            if uai in identities:
                identities[uai].attached_to.append(r.address)
    return list(identities.values())


def _target(r: Resource, attr: str, identities: dict[str, Identity] | None = None) -> str | None:
    """Resolve an attribute to an address, or keep a literal. None = present but unresolvable."""
    for ref in r.refs.get(attr, []):
        if identities is None or ref in identities:
            return ref
        # e.g. azurerm_linux_virtual_machine.vm.identity[0].principal_id -> system identity
        if f"{ref}.identity" in identities:
            return f"{ref}.identity"
    val = r.attributes.get(attr)
    if isinstance(val, str) and "${" not in val:
        return val
    return None


def _assignment(
    r: Resource, identities: dict[str, Identity], unresolved: list[str]
) -> RoleAssignment:
    kind, principal_attr, role_attrs, scope_attr = ASSIGNMENT_TYPES[r.type]
    role_attr = next((a for a in role_attrs if a in r.attributes), role_attrs[0])
    principal = _target(r, principal_attr, identities)
    role = _target(r, role_attr)
    if m := APP_ROLE.search(str(r.attributes.get(role_attr, ""))):
        role = m.group(1)
    scope = _target(r, scope_attr) if scope_attr else "/"
    for attr, got in ((principal_attr, principal), (role_attr, role), (scope_attr, scope)):
        if attr and got is None and attr in r.attributes:
            unresolved.append(f"{r.address}.{attr}: {r.attributes[attr]}")
    return RoleAssignment(address=r.address, kind=kind, principal=principal, role=role, scope=scope)
