"""Turn an Inventory into an attack graph: nodes = identities and resources, edges = what an
attacker holding the source can do to the target. Deterministic, no LLM."""

# annotations stay strings: nx.MultiDiGraph[str] is only generic in the type stubs
from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Any

import networkx as nx

from cloudthreat.models import AssignmentKind, Finding, Inventory, Resource, RoleAssignment
from cloudthreat.parsers.terraform_hcl import find_refs

INTERNET = "internet"
ENTRA = "entra_directory"

# shortcut: a few common built-in roles only; load the full Azure role catalogue in phase 2.
BUILTIN_ROLES: dict[str, tuple[list[str], list[str]]] = {  # name -> (actions, not_actions)
    "owner": (["*"], []),
    "contributor": (["*"], ["Microsoft.Authorization/*/Write", "Microsoft.Authorization/*/Delete"]),
    "reader": (["*/read"], []),
    "user access administrator": (["*/read", "Microsoft.Authorization/*"], []),
    "virtual machine contributor": (["Microsoft.Compute/virtualMachines/*"], []),
    "website contributor": (["Microsoft.Web/sites/*"], []),
    "key vault administrator": (["Microsoft.KeyVault/vaults/*"], []),
    "key vault secrets officer": (["Microsoft.KeyVault/vaults/secrets/*"], []),
    "key vault secrets user": (["Microsoft.KeyVault/vaults/secrets/getSecret/action"], []),
    "storage blob data owner": (
        ["Microsoft.Storage/storageAccounts/blobServices/containers/*"],
        [],
    ),
    "storage blob data contributor": (
        ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/*"],
        [],
    ),
    "storage blob data reader": (
        ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"],
        [],
    ),
}

# edge -> (target kind, actions that grant it: any one is enough)
CAPABILITIES: list[tuple[str, str, list[str]]] = [
    (
        "CAN_EXECUTE_CODE",
        "vm",
        [
            "Microsoft.Compute/virtualMachines/runCommand/action",
            "Microsoft.Compute/virtualMachines/extensions/write",
        ],
    ),
    (
        "CAN_EXECUTE_CODE",
        "app",
        [
            "Microsoft.Web/sites/publish/action",  # deploy code
            "Microsoft.Web/sites/publishxml/action",  # get deployment credentials
            "Microsoft.Web/sites/host/listkeys/action",  # function master key = admin API
            "Microsoft.Web/sites/config/list/action",
            "Microsoft.Web/sites/write",
        ],
    ),
    (
        "CAN_READ_SECRET",
        "key_vault",
        [
            "Microsoft.KeyVault/vaults/secrets/getSecret/action",
            "Microsoft.KeyVault/vaults/write",  # can add itself an access policy
        ],
    ),
    (
        "CAN_READ_DATA",
        "storage",
        [
            "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
            "Microsoft.Storage/storageAccounts/listkeys/action",
            "Microsoft.Storage/storageAccounts/listAccountSas/action",
        ],
    ),
]


def resource_kind(rtype: str) -> str | None:
    if rtype.endswith("virtual_machine"):
        return "vm"
    if "function_app" in rtype or "web_app" in rtype or rtype == "azurerm_app_service":
        return "app"
    if rtype == "azurerm_key_vault":
        return "key_vault"
    if rtype == "azurerm_storage_account":
        return "storage"
    return None


def _first_block(r: Resource, attr: str) -> dict[str, Any]:
    blocks = r.attributes.get(attr)
    return blocks[0] if isinstance(blocks, list) and blocks and isinstance(blocks[0], dict) else {}


def _role_permissions(
    a: RoleAssignment, by_address: dict[str, Resource]
) -> tuple[list[str], list[str]]:
    """(actions incl. data actions, not_actions) granted by an Azure RBAC assignment."""
    if a.role in by_address:  # custom role definition from this Terraform
        p = _first_block(by_address[a.role], "permissions")
        return (
            list(p.get("actions", [])) + list(p.get("data_actions", [])),
            list(p.get("not_actions", [])) + list(p.get("not_data_actions", [])),
        )
    return BUILTIN_ROLES.get((a.role or "").lower(), ([], []))


def grants(needed: str, actions: list[str], not_actions: list[str]) -> bool:
    """Azure action matching: case-insensitive, '*' wildcards, not_actions subtracted."""
    n = needed.lower()
    return any(fnmatchcase(n, g.lower()) for g in actions) and not any(
        fnmatchcase(n, x.lower()) for x in not_actions
    )


def _covered(scope: str, by_address: dict[str, Resource]) -> list[Resource]:
    """Resources inside a scope: subscription = all, resource group = its members, else itself."""
    s = by_address.get(scope)
    if s is not None and s.type == "azurerm_subscription":
        return list(by_address.values())
    if s is not None and s.type == "azurerm_resource_group":
        return [r for r in by_address.values() if scope in r.refs.get("resource_group_name", [])]
    return [s] if s is not None else []


def _exposed(r: Resource, by_address: dict[str, Resource]) -> bool:
    """Reachable from the Internet at network level (authentication is a separate question)."""
    kind = resource_kind(r.type)
    if r.attributes.get("public_network_access_enabled") is False:
        return False
    if kind == "app":
        return True  # App Service / Functions are public unless told otherwise
    if kind == "storage":
        return str(_first_block(r, "network_rules").get("default_action", "")).lower() != "deny"
    if kind == "key_vault":
        return str(_first_block(r, "network_acls").get("default_action", "")).lower() != "deny"
    if kind == "vm":  # shortcut: public IP on a NIC only; NSG rules are not evaluated yet
        nics = [by_address[n] for n in r.refs.get("network_interface_ids", []) if n in by_address]
        return any(
            "public_ip_address_id" in ip
            for nic in nics
            for ip in nic.attributes.get("ip_configuration", [])
            if isinstance(ip, dict)
        )
    return False


def _identity_of(addresses: list[str], identities: set[str]) -> str | None:
    for a in addresses:
        if a in identities:
            return a
        if f"{a}.identity" in identities:
            return f"{a}.identity"
    return None


def _credential_owner(
    ref: str, raw: str, by_address: dict[str, Resource], identities: set[str]
) -> str | None:
    """Principal whose credential the expression `raw` reads through `ref`, if any:
    a user's password, or the secret of an application / service principal password."""
    if ref in identities and f"{ref}.password" in raw:
        return ref
    pw = by_address.get(ref)
    if pw is None or f"{ref}.value" not in raw:
        return None
    if pw.type == "azuread_service_principal_password":
        return next(iter(pw.refs.get("service_principal_id", [])), None)
    if pw.type == "azuread_application_password":
        apps = pw.refs.get("application_id", []) + pw.refs.get("application_object_id", [])
        for sp in by_address.values():  # the application signs in as its service principal
            sp_apps = sp.refs.get("client_id", []) + sp.refs.get("application_id", [])
            if sp.type == "azuread_service_principal" and set(apps) & set(sp_apps):
                return sp.address
    return None


def build_graph(inv: Inventory) -> nx.MultiDiGraph[str]:
    g: nx.MultiDiGraph[str] = nx.MultiDiGraph()
    by_address = {r.address: r for r in inv.resources}
    identities = {i.address for i in inv.identities}

    g.add_node(INTERNET, kind="internet")
    for r in inv.resources:
        g.add_node(r.address, kind="resource", type=r.type)
    for i in inv.identities:
        g.add_node(i.address, kind="identity", identity_kind=i.kind.value)

    # RUNS_AS: compute -> managed identity; application -> its service principal
    for i in inv.identities:
        for compute in i.attached_to:
            g.add_edge(compute, i.address, key="RUNS_AS")
    for r in inv.resources:
        if r.type == "azuread_service_principal":
            for app in r.refs.get("client_id", []) + r.refs.get("application_id", []):
                if app in by_address and by_address[app].type == "azuread_application":
                    g.add_edge(app, r.address, key="RUNS_AS")

    # OWNS: owner of an application / service principal can add a credential to it
    for r in inv.resources:
        for owner in r.refs.get("owners", []):
            if owner in identities:
                g.add_edge(owner, r.address, key="OWNS")

    # HAS_ROLE, plus the concrete capabilities the role grants
    for a in inv.role_assignments:
        if a.principal is None or a.scope is None:
            continue  # unresolved: listed in inventory.unresolved, never guessed
        target = ENTRA if a.kind is AssignmentKind.ENTRA_ROLE else a.scope
        if target not in g:
            g.add_node(target, kind="external")
        if a.principal not in g:
            g.add_node(a.principal, kind="external")
        role_name = a.role
        if (role_res := by_address.get(a.role or "")) is not None:  # readable name, not an address
            attrs = role_res.attributes
            role_name = attrs.get("display_name") or attrs.get("name") or a.role
        rbac = a.kind is AssignmentKind.AZURE_RBAC
        actions, not_actions = _role_permissions(a, by_address) if rbac else ([], [])
        g.add_edge(
            a.principal,
            target,
            key="HAS_ROLE",
            via=a.address,
            assignment=a.kind.value,
            role=role_name,
            actions=actions,  # read by rules.py (e.g. roleAssignments/write)
            not_actions=not_actions,
        )
        if not rbac:
            continue  # Entra roles / Graph permissions are interpreted by rules.py
        for res in _covered(a.scope, by_address):
            for edge, kind, needed in CAPABILITIES:
                if resource_kind(res.type) == kind and any(
                    grants(n, actions, not_actions) for n in needed
                ):
                    g.add_edge(a.principal, res.address, key=edge, via=a.address)

    # STORES_CREDENTIAL_OF: a Key Vault secret whose value is a principal's credential
    for r in inv.resources:
        if r.type != "azurerm_key_vault_secret":
            continue
        raw = str(r.attributes.get("value", ""))
        for ref in r.refs.get("value", []):
            holder = _credential_owner(ref, raw, by_address, identities)
            if holder is None:
                continue
            for vault in r.refs.get("key_vault_id", []):  # one edge per (vault, holder)
                g.add_edge(vault, holder, key="STORES_CREDENTIAL_OF", via=r.address)

    # Key Vault access policies (inline blocks and standalone resources)
    for r in inv.resources:
        if r.type == "azurerm_key_vault":
            pairs = [(r.address, p) for p in r.attributes.get("access_policy", [])]
        elif r.type == "azurerm_key_vault_access_policy":
            pairs = [(v, r.attributes) for v in r.refs.get("key_vault_id", [])]
        else:
            continue
        for vault, policy in pairs:
            perms = [str(p).lower() for p in policy.get("secret_permissions", [])]
            who = _identity_of(find_refs(policy.get("object_id")), identities)
            if who and "get" in perms:
                g.add_edge(who, vault, key="CAN_READ_SECRET", via=f"{r.address}.access_policy")

    # EXPOSED_TO_INTERNET
    for r in inv.resources:
        if not r.data and _exposed(r, by_address):
            g.add_edge(INTERNET, r.address, key="EXPOSED_TO_INTERNET")
    return g


def attach_findings(g: nx.MultiDiGraph[str], findings: list[Finding]) -> list[Finding]:
    """Store each finding's rule ID on its node. Returns findings with no matching node
    (e.g. resources inside modules, which the parser does not follow)."""
    unattached = []
    for f in findings:
        if f.node_id in g:
            g.nodes[f.node_id].setdefault("findings", []).append(f.rule_id)
        else:
            unattached.append(f)
    return unattached


def role_warnings(inv: Inventory) -> list[str]:
    """Azure RBAC roles neither defined in this Terraform nor in BUILTIN_ROLES: their
    capabilities are ignored, so the scan says so instead of staying silent."""
    by_address = {r.address: r for r in inv.resources}
    return [
        f"unknown Azure role '{a.role}' ({a.address}): its permissions are not evaluated"
        for a in inv.role_assignments
        if a.kind is AssignmentKind.AZURE_RBAC
        and a.principal is not None
        and a.scope is not None
        and a.role is not None
        and a.role not in by_address
        and a.role.lower() not in BUILTIN_ROLES
    ]
