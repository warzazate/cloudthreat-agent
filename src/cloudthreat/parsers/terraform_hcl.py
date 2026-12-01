"""Read one Terraform directory (and its local modules) into an Inventory. Static: no terraform
binary, no cloud access."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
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
VAR = re.compile(r"(?<![\w.-])var\.([A-Za-z_][\w-]*)")
# module.m.x or module.m[0].x (module with count / for_each)
MODULE_OUTPUT = re.compile(
    r"(?<![\w.-])module\.([A-Za-z_][\w-]*)(?:\[[^\]]*\])?\.([A-Za-z_][\w-]*)"
)
# local.x, and local.x.attr (attr matters when local.x is a whole module object)
LOCAL = re.compile(r"(?<![\w.-])local\.([A-Za-z_][\w-]*)(?:\.([A-Za-z_][\w-]*))?")
WHOLE_MODULE = re.compile(r"\$\{module\.([A-Za-z_][\w-]*)(?:\[[^\]]*\])?\}")
MAX_MODULE_DEPTH = 10  # guards against module cycles
BLOCK_START = re.compile(r'^\s*(?:resource|data)\s+"', re.M)
# app_role_ids["RoleManagement.ReadWrite.Directory"]: the permission name is what matters
APP_ROLE = re.compile(r'app_role_ids\["([^"]+)"\]')
# Light evaluation: a whole expression that is one reference, or `var.x ? n : m` (count)
SIMPLE = re.compile(r"\$\{(var|local|each)\.([A-Za-z_][\w-]*)\}")
TERNARY = re.compile(r"\$\{var\.([A-Za-z_][\w-]*) \? (\d+) : (\d+)\}")
# `var.x != "" ? 1 : 0` (azd templates: optional principal_id)
COMPARE = re.compile(r'\$\{var\.([A-Za-z_][\w-]*) (==|!=) "([^"]*)" \? (\d+) : (\d+)\}')
# data.azurerm_client_config: its object_id is the principal running terraform (Microsoft:
# "The object ID of the authenticated principal"); its other attributes are never a target
CLIENT_CONFIG = re.compile(r"(^|\.)data\.azure(rm|ad)_client_config\.[^.]+$")
CLIENT_CONFIG_TYPES = ("azurerm_client_config", "azuread_client_config")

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


@dataclass
class _Scope:
    """One Terraform module instance: the root directory or a local `module` block."""

    prefix: str  # "" for the root, "module.a." inside module a (Terraform address syntax)
    args: dict[str, Any]  # input values set by the parent's module block
    parent: _Scope | None
    outputs: dict[str, Any] = field(default_factory=dict)
    children: dict[str, _Scope] = field(default_factory=dict)
    declared: set[str] = field(default_factory=set)  # variable blocks of this module
    variables: dict[str, Any] = field(default_factory=dict)  # literal values only
    locals: dict[str, Any] = field(default_factory=dict)  # raw expressions


def _literal(value: Any) -> bool:
    return "${" not in str(value)


def _resolve(expr: Any, scope: _Scope, each: dict[str, Any] | None = None, depth: int = 0) -> Any:
    """Literal value of expr, or None when unknown. Follows only single references (var.x,
    local.x, each.key, each.value) and `var.x ? n : m`; never guesses a missing value."""
    if expr is None or _literal(expr):
        return expr
    if not isinstance(expr, str) or depth > MAX_MODULE_DEPTH:
        return None
    if m := TERNARY.fullmatch(expr):
        cond = scope.variables.get(m[1])
        return int(m[2] if cond else m[3]) if isinstance(cond, bool) else None
    if m := COMPARE.fullmatch(expr):
        val = scope.variables.get(m[1])
        if not isinstance(val, str):
            return None
        return int(m[4] if (val == m[3]) == (m[2] == "==") else m[5])
    if not (m := SIMPLE.fullmatch(expr)):
        return None
    kind, name = m.groups()
    if kind == "each":
        return None if each is None else each.get(name)
    if kind == "local":
        return _resolve(scope.locals.get(name), scope, None, depth + 1)
    return scope.variables.get(name)


def _load(f: Path) -> tuple[dict[str, Any], int]:
    """Parsed document, and the number of resource / data blocks the raw text declares."""
    # python-hcl2 misses a heredoc end marker followed by spaces ("EOF ") and then swallows
    # every block up to the next marker, silently (seen in AzureGoat main.tf): strip them.
    text = "\n".join(line.rstrip() for line in f.read_text(encoding="utf-8").splitlines())
    try:
        return dict(hcl2.loads(text + "\n")), len(BLOCK_START.findall(text))
    except Exception as e:
        raise ValueError(f"{f}: cannot parse HCL: {e}") from e


def _named(doc: dict[str, Any], kind: str) -> list[tuple[str, dict[str, Any]]]:
    return [
        (n.strip('"'), _clean(body)) for block in doc.get(kind, []) for n, body in block.items()
    ]


def _read(
    path: Path,
    root: Path,
    scope: _Scope,
    raw: list[tuple[_Scope, bool, str, str, str, dict[str, Any]]],
    unresolved: list[str],
    depth: int,
) -> None:
    for f in sorted(path.glob("*.tf")):
        doc, declared = _load(f)
        real = f.resolve()  # root is resolved: compare resolved paths, whatever the cwd
        fname = real.relative_to(root).as_posix() if real.is_relative_to(root) else str(f)
        parsed = sum(
            len(named) for k in ("resource", "data") for b in doc.get(k, []) for named in b.values()
        )
        if parsed < declared:  # never lose blocks silently
            unresolved.append(
                f"parser: {fname}: {declared - parsed} resource/data block(s) "
                "in the text were not parsed"
            )
        for block_kind in ("resource", "data"):
            for block in doc.get(block_kind, []):
                for rtype, named in block.items():
                    for name, body in named.items():
                        rtype, name = rtype.strip('"'), name.strip('"')
                        raw.append((scope, block_kind == "data", rtype, name, fname, _clean(body)))
        for name, body in _named(doc, "output"):
            scope.outputs[name] = body.get("value")
        for name, body in _named(doc, "variable"):
            scope.declared.add(name)
            if "default" in body and _literal(body["default"]):
                scope.variables[name] = body["default"]
        for block in doc.get("locals", []):
            scope.locals.update(_clean(block))
        for name, body in _named(doc, "module"):
            address, source = f"{scope.prefix}module.{name}", str(body.get("source", ""))
            child_dir = (path / source).resolve()
            if not source.startswith(("./", "../")):
                unresolved.append(f"{address}: remote module source {source!r} not followed")
            elif depth >= MAX_MODULE_DEPTH or not child_dir.is_dir():
                unresolved.append(f"{address}: module source {source!r} not readable")
            else:
                child = _Scope(prefix=f"{address}.", args=body, parent=scope)
                scope.children[name] = child
                _read(child_dir, root, child, raw, unresolved, depth + 1)
    _set_inputs(path, scope)


def _set_inputs(path: Path, scope: _Scope) -> None:
    """Variable values that override the defaults: module arguments for a module, tfvars files
    for the root. A non-literal value is unknown: the default is dropped, not kept.
    Terraform loads terraform.tfvars, then *.auto.tfvars in lexical order, later ones winning
    (developer.hashicorp.com/terraform/language/values/variables#variable-definition-precedence).
    shortcut: *.tfvars.json, -var and TF_VAR_ are not read; add them if a project needs them."""
    if scope.parent is not None:
        inputs = {k: v for k, v in scope.args.items() if k in scope.declared}
    else:
        inputs = {}
        for f in [path / "terraform.tfvars", *sorted(path.glob("*.auto.tfvars"))]:
            if f.is_file():
                inputs.update(_clean(_load(f)[0]))
    for name, value in inputs.items():
        if _literal(value):
            scope.variables[name] = value
        else:
            scope.variables.pop(name, None)


def _instances(scope: _Scope, rtype: str, body: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """(address suffix, body) of each instance of a block. Only role assignment blocks are
    evaluated: count = 0 drops the block, for_each over a literal map or list gives one instance
    per key, and the principal / role / scope take their literal value when it is known.
    Variable values (possibly secrets from tfvars) never land in any other attribute."""
    if rtype not in ASSIGNMENT_TYPES:
        return [("", body)]
    if _resolve(body.get("count"), scope) == 0:
        return []
    each_of = _resolve(body.get("for_each"), scope)
    pairs: list[tuple[Any, Any] | None]
    if isinstance(each_of, dict):
        pairs = list(each_of.items())
    elif isinstance(each_of, list):
        pairs = [(v, v) for v in each_of]
    else:
        pairs = [None]  # no for_each, or unknown: one instance, as before
    _, principal, roles, target = ASSIGNMENT_TYPES[rtype]
    out = []
    for pair in pairs:
        each = {"key": pair[0], "value": pair[1]} if pair else None
        b = dict(body)
        for attr in (principal, *roles, target):
            if attr in b and isinstance(v := _resolve(b[attr], scope, each), str):
                b[attr] = v
        out.append((f'["{pair[0]}"]' if pair else "", b))
    return out


COND = re.compile(r'var\.([A-Za-z_][\w-]*)(?: (==|!=) "([^"]*)")?')


def _split_ternary(inner: str) -> tuple[str, str, str] | None:
    """cond, then, else of a top-level `c ? a : b` (brackets, strings and nesting skipped)."""
    depth, quoted, q, pending = 0, False, -1, 0
    for i, ch in enumerate(inner):
        if ch == '"' and inner[i - 1 : i] != "\\":
            quoted = not quoted
        if quoted:
            continue
        depth += ch in "([{"
        depth -= ch in ")]}"
        if depth or ch not in "?:":
            continue
        if ch == "?":
            if q < 0:
                q = i
            else:
                pending += 1
        elif q >= 0:
            if pending:
                pending -= 1
            else:
                return inner[:q].strip(), inner[q + 1 : i].strip(), inner[i + 1 :].strip()
    return None


def _branch(text: str, scope: _Scope) -> str | None:
    """The branch of a whole-expression ternary on a known variable, else None."""
    if not (text.startswith("${") and text.endswith("}")):
        return None
    parts = _split_ternary(text[2:-1])
    if parts is None or not (m := COND.fullmatch(parts[0])):
        return None
    val = scope.variables.get(m[1])
    if m[2] is None:
        if not isinstance(val, bool):
            return None
        cond = val
    elif isinstance(val, str):
        cond = (val == m[3]) == (m[2] == "==")
    else:
        return None
    return "${" + (parts[1] if cond else parts[2]) + "}"


def _scope_refs(value: Any, scope: _Scope, depth: int = 0) -> list[str]:
    """Addresses referenced by value inside scope, following locals (local.x), module inputs
    (var.x) and outputs (module.m.x) when they are themselves references."""
    if isinstance(value, str) and (chosen := _branch(value, scope)) is not None:
        value = chosen  # only the branch the variables select
    found = [scope.prefix + a for a in find_refs(value)]
    text = str(value)
    if "${" in text and depth < MAX_MODULE_DEPTH:
        if scope.parent is not None:
            for var in VAR.findall(text):
                if var in scope.args:
                    found += _scope_refs(scope.args[var], scope.parent, depth + 1)
        for name, attr in LOCAL.findall(text):
            if name in scope.locals:
                expr = scope.locals[name]
                expr = _branch(expr, scope) or expr if isinstance(expr, str) else expr
                if attr and isinstance(expr, str) and (m := WHOLE_MODULE.fullmatch(expr)):
                    expr = f"${{module.{m[1]}.{attr}}}"  # local = module object: its output
                found += _scope_refs(expr, scope, depth + 1)
        for mod, out in MODULE_OUTPUT.findall(text):
            child = scope.children.get(mod)
            if child is not None and out in child.outputs:
                found += _scope_refs(child.outputs[out], child, depth + 1)
    return list(dict.fromkeys(found))


def parse_dir(path: Path) -> Inventory:
    """Parse every *.tf file of one directory, and of the local modules it calls
    (source = "./..."). Resources inside a module get Terraform addresses: module.a.type.name.
    shortcut: count / for_each on modules are ignored (one instance); remote modules need --plan;
    count / for_each on resources are evaluated only for role assignments (_instances)."""
    return build_inventory(*read_resources(path))


def read_resources(path: Path) -> tuple[list[Resource], list[str]]:
    """Resources of parse_dir and what could not be resolved, before identities and role
    assignments are derived (--plan completes them in between)."""
    raw: list[tuple[_Scope, bool, str, str, str, dict[str, Any]]] = []
    unresolved: list[str] = []
    _read(path, path.resolve(), _Scope(prefix="", args={}, parent=None), raw, unresolved, 0)

    def addr(scope: _Scope, is_data: bool, rtype: str, name: str) -> str:
        return scope.prefix + ("data." if is_data else "") + f"{rtype}.{name}"

    blocks = [
        (sc, addr(sc, d, t, n) + suffix, d, t, n, fname, b)
        for sc, d, t, n, fname, body in raw
        for suffix, b in _instances(sc, t, body)
    ]
    addresses = {a for _, a, *_ in blocks}
    resources: list[Resource] = []
    for scope, address, is_data, rtype, name, fname, body in blocks:
        refs: dict[str, list[str]] = {}
        for attr, val in body.items():
            found = _scope_refs(val, scope)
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
    return resources, unresolved


def build_inventory(resources: list[Resource], unresolved: list[str]) -> Inventory:
    """Identities and role assignments derived from the resources."""
    unresolved = list(unresolved)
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


AKS_TYPES = ("azurerm_kubernetes_cluster", "azurerm_kubernetes_automatic_cluster")


def _identities(resources: list[Resource]) -> list[Identity]:
    identities = {
        r.address: Identity(address=r.address, kind=IDENTITY_TYPES[r.type])
        for r in resources
        if r.type in IDENTITY_TYPES
    }
    for r in resources:  # whoever runs terraform: owner or principal in many templates
        if r.data and r.type in CLIENT_CONFIG_TYPES:
            identities[r.address] = Identity(address=r.address, kind=IdentityKind.DEPLOYER)
    for r in resources:
        if r.type in AKS_TYPES:
            # runCommand reaches the nodes' kubelet identity, not the control-plane `identity`
            # shortcut: kubelet identity created by AKS itself (no block) is not modelled
            for uai in r.refs.get("kubelet_identity", []):
                if uai in identities:
                    identities[uai].attached_to.append(r.address)
            continue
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
        if CLIENT_CONFIG.search(ref):
            if identities is not None:
                return ref  # principal_id = client_config.object_id: the deployer
            continue  # e.g. "/subscriptions/${...subscription_id}/...": part of a string
        if identities is None or ref in identities:
            return ref
        # e.g. azurerm_linux_virtual_machine.vm.identity[0].principal_id -> system identity
        if f"{ref}.identity" in identities:
            return f"{ref}.identity"
    val = r.attributes.get(attr)
    if isinstance(val, str) and val and "${" not in val:  # "" is no object ID nor scope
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
