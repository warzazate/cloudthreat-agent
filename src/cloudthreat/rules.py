"""Escalation and access patterns found in the attack graph (S4).

Every rule cites its sources: Microsoft documentation (what the permission grants) plus public
offensive research or MITRE ATT&CK (how it is abused). No rule without sources.
A path's steps are real graph edges; its target is what the rule concludes the entry can reach."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import cast

import networkx as nx

from cloudthreat.graph.build import ENTRA, grants, resource_kind
from cloudthreat.models import AttackPath, PathStep

MS = "https://learn.microsoft.com/en-us"
BH = "https://bloodhound.specterops.io/resources/edges"
ATTACK = "https://attack.mitre.org/techniques"
GLOBAL_ADMIN = "entra_role:Global Administrator"
AZURE_ROOT = "azure_scope:/ (User Access Administrator)"
# the role / permission covers every application in the tenant, not only those in this Terraform
TENANT_APPS = "entra:any application in the tenant (outside this Terraform)"
# R15 proves only this capability; paths.py chains it to Global Administrator through R14
GRAPH_ROLE_MANAGEMENT = "graph_permission:RoleManagement.ReadWrite.Directory"

type Graph = nx.MultiDiGraph[str]  # lazy: MultiDiGraph is generic only in the type stubs
Match = Iterator[tuple[str, list[PathStep]]]  # (target, steps)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    techniques: tuple[str, ...]
    sources: tuple[str, ...]
    match: Callable[[Graph], Match]


def _edges(g: Graph, key: str) -> Iterator[tuple[str, str, dict[str, object]]]:
    # HAS_ROLE edges are keyed HAS_ROLE:<assignment address>, one per assignment
    return (
        (u, v, d)
        for u, v, k, d in g.edges(keys=True, data=True)
        if k == key or k.startswith(f"{key}:")
    )


def _step(u: str, v: str, edge: str, detail: object = None) -> PathStep:
    return PathStep(src=u, dst=v, edge=edge, detail=None if detail is None else str(detail))


def _role(d: dict[str, object]) -> str:
    return str(d.get("role") or "").lower()


def _app_service_principals(g: Graph) -> list[str]:
    """Service principals of applications defined in this Terraform (application -RUNS_AS-> SP)."""
    return sorted(
        {v for u, v, _ in _edges(g, "RUNS_AS") if g.nodes[u].get("type") == "azuread_application"}
    )


def _entra_role(*names: str) -> Callable[[Graph], Iterator[tuple[str, str, dict[str, object]]]]:
    wanted = {n.lower() for n in names}
    return lambda g: (
        (u, v, d) for u, v, d in _edges(g, "HAS_ROLE") if v == ENTRA and _role(d) in wanted
    )


def _graph_permission(name: str) -> Callable[[Graph], Iterator[tuple[str, str, dict[str, object]]]]:
    return lambda g: (
        (u, v, d)
        for u, v, d in _edges(g, "HAS_ROLE")
        if d.get("assignment") == "app_role" and _role(d) == name.lower()
    )


# --- matchers -------------------------------------------------------------------------------


def m_role_assignment_write(g: Graph) -> Match:
    for u, v, d in _edges(g, "HAS_ROLE"):
        actions = cast(list[str], d.get("actions") or [])
        not_actions = cast(list[str], d.get("not_actions") or [])
        if grants("Microsoft.Authorization/roleAssignments/write", actions, not_actions):
            yield v, [_step(u, v, "HAS_ROLE", d.get("role"))]


def m_app_admin(g: Graph) -> Match:
    for u, v, d in _entra_role("Application Administrator", "Cloud Application Administrator")(g):
        for sp in [*_app_service_principals(g), TENANT_APPS]:
            if sp != u:
                yield sp, [_step(u, v, "HAS_ROLE", d.get("role"))]


def m_privileged_role_admin(g: Graph) -> Match:
    for u, v, d in _entra_role("Privileged Role Administrator", "Global Administrator")(g):
        yield GLOBAL_ADMIN, [_step(u, v, "HAS_ROLE", d.get("role"))]


def m_global_admin_elevate(g: Graph) -> Match:
    for u, v, d in _entra_role("Global Administrator")(g):
        yield AZURE_ROOT, [_step(u, v, "HAS_ROLE", d.get("role"))]


def m_graph_role_management(g: Graph) -> Match:
    for u, v, d in _graph_permission("RoleManagement.ReadWrite.Directory")(g):
        yield GLOBAL_ADMIN, [_step(u, v, "HAS_ROLE", d.get("role"))]


def m_graph_app_role_assignment(g: Graph) -> Match:
    for u, v, d in _graph_permission("AppRoleAssignment.ReadWrite.All")(g):
        yield GRAPH_ROLE_MANAGEMENT, [_step(u, v, "HAS_ROLE", d.get("role"))]


def m_stored_credential(g: Graph) -> Match:
    for u, v, d in _edges(g, "STORES_CREDENTIAL_OF"):
        yield v, [_step(u, v, "STORES_CREDENTIAL_OF", d.get("via"))]


def m_graph_application_rw(g: Graph) -> Match:
    for u, v, d in _graph_permission("Application.ReadWrite.All")(g):
        for sp in [*_app_service_principals(g), TENANT_APPS]:
            if sp != u:
                yield sp, [_step(u, v, "HAS_ROLE", d.get("role"))]


def m_owner(g: Graph) -> Match:
    for u, v, _ in _edges(g, "OWNS"):
        if g.nodes[v].get("type") == "azuread_service_principal":
            yield v, [_step(u, v, "OWNS")]
        for _, sp, k in g.out_edges(v, keys=True):
            if k == "RUNS_AS":  # owned application -> its service principal
                yield sp, [_step(u, v, "OWNS"), _step(v, sp, "RUNS_AS")]


def m_group(g: Graph) -> Match:
    for u, v, _ in _edges(g, "MEMBER_OF"):
        yield v, [_step(u, v, "MEMBER_OF")]
    for u, v, _ in _edges(g, "OWNS"):
        if g.nodes[v].get("type") == "azuread_group":
            yield v, [_step(u, v, "OWNS")]


def _exec_takeover(kind: str) -> Callable[[Graph], Match]:
    def match(g: Graph) -> Match:
        for u, res, _ in _edges(g, "CAN_EXECUTE_CODE"):
            if resource_kind(str(g.nodes[res].get("type", ""))) != kind:
                continue
            for _, mi, k in g.out_edges(res, keys=True):
                if k == "RUNS_AS" and mi != u:
                    yield mi, [_step(u, res, "CAN_EXECUTE_CODE"), _step(res, mi, "RUNS_AS")]

    return match


def _direct(edge: str) -> Callable[[Graph], Match]:
    return lambda g: ((v, [_step(u, v, edge)]) for u, v, _ in _edges(g, edge))


RULES: list[Rule] = [
    Rule(
        "R10",
        "Can write Azure role assignments: grants itself any role (e.g. Owner) on the scope",
        ("T1098.003",),
        (
            f"{MS}/azure/role-based-access-control/built-in-roles/privileged",
            f"{BH}/az-user-access-administrator",
            f"{ATTACK}/T1098/003/",
        ),
        m_role_assignment_write,
    ),
    Rule(
        "R11",
        "Entra (Cloud) Application Administrator: adds a secret to any application, signs in as it",
        ("T1098.001", "T1078.004"),
        (
            f"{MS}/entra/identity/role-based-access-control/permissions-reference",
            f"{MS}/entra/identity/role-based-access-control/delegate-app-roles",
            f"{BH}/az-add-secret",
            f"{ATTACK}/T1098/001/",
        ),
        m_app_admin,
    ),
    Rule(
        "R12",
        "Privileged Role Administrator / Global Administrator: grants any Entra role",
        ("T1098.003",),
        (
            f"{MS}/entra/identity/role-based-access-control/permissions-reference",
            f"{BH}/az-privileged-role-admin",
            f"{BH}/az-global-admin",
            f"{ATTACK}/T1098/003/",
        ),
        m_privileged_role_admin,
    ),
    Rule(
        "R13",
        "Global Administrator: elevates to User Access Administrator at Azure root scope (/)",
        ("T1098.003",),
        (
            f"{MS}/azure/role-based-access-control/elevate-access-global-admin",
            f"{BH}/az-global-admin",
            f"{ATTACK}/T1098/003/",
        ),
        m_global_admin_elevate,
    ),
    Rule(
        "R14",
        "Graph RoleManagement.ReadWrite.Directory: assigns itself Global Administrator",
        ("T1098.003",),
        (f"{MS}/graph/permissions-reference", f"{BH}/az-mg-grant-role", f"{ATTACK}/T1098/003/"),
        m_graph_role_management,
    ),
    Rule(
        "R15",
        "Graph AppRoleAssignment.ReadWrite.All: grants itself RoleManagement.ReadWrite.Directory",
        ("T1098.003",),
        (
            f"{MS}/graph/permissions-reference",
            f"{BH}/az-mg-grant-app-roles",
            f"{ATTACK}/T1098/003/",
        ),
        m_graph_app_role_assignment,
    ),
    Rule(
        "R16",
        "Graph Application.ReadWrite.All: adds a secret to any application, signs in as it",
        ("T1098.001", "T1078.004"),
        (f"{MS}/graph/permissions-reference", f"{BH}/az-mg-add-secret", f"{ATTACK}/T1098/001/"),
        m_graph_application_rw,
    ),
    Rule(
        "R17",
        "Owner of an application / service principal: adds a secret, signs in as it",
        ("T1098.001", "T1078.004"),
        (
            f"{MS}/graph/api/application-addpassword",
            f"{MS}/entra/identity/enterprise-apps/overview-assign-app-owners",
            f"{BH}/az-owns",
            f"{ATTACK}/T1098/001/",
        ),
        m_owner,
    ),
    Rule(
        "R28",
        "Member or owner of a group: holds the group's roles (an owner adds itself)",
        ("T1098", "T1078.004"),
        (
            f"{MS}/azure/role-based-access-control/overview",
            f"{MS}/entra/fundamentals/how-to-manage-groups",
            f"{BH}/az-member-of",
            f"{BH}/az-add-members",
            f"{ATTACK}/T1098/",
        ),
        m_group,
    ),
    Rule(
        "R18",
        "Code execution on a VM (Run Command / extension): takes over its managed identity",
        ("T1651", "T1078.004"),
        (
            f"{MS}/azure/virtual-machines/run-command-overview",
            f"{MS}/azure/role-based-access-control/permissions/compute",
            f"{MS}/entra/identity/managed-identities-azure-resources/how-managed-identities-work-vm",
            f"{BH}/az-managed-identity",
            f"{ATTACK}/T1651/",
        ),
        _exec_takeover("vm"),
    ),
    Rule(
        "R19",
        "Code deployment on App Service / Functions: takes over its managed identity",
        ("T1648", "T1078.004"),
        (
            f"{MS}/azure/role-based-access-control/permissions/web-and-mobile",
            f"{MS}/azure/app-service/overview-managed-identity",
            f"{BH}/az-website-contributor",
            f"{BH}/az-managed-identity",
            f"{ATTACK}/T1648/",
        ),
        _exec_takeover("app"),
    ),
    Rule(
        "R23",
        "Runbook written in an Automation Account: takes over its managed identity",
        ("T1078.004",),  # no ATT&CK technique for runbook execution (T1651 = commands in VMs)
        (
            f"{MS}/azure/role-based-access-control/permissions/management-and-governance",
            f"{MS}/azure/automation/add-user-assigned-identity",
            f"{BH}/az-automation-contributor",
            "https://specterops.io/blog/2022/06/06/managed-identity-attack-paths-part-1-automation-accounts/",
            f"{ATTACK}/T1078/004/",
        ),
        _exec_takeover("automation"),
    ),
    Rule(
        "R24",
        "Logic App workflow edited: takes over its managed identity (token sent out)",
        ("T1078.004",),  # same as R23: no ATT&CK technique for editing a workflow
        (
            f"{MS}/azure/role-based-access-control/permissions/integration",
            f"{MS}/azure/role-based-access-control/built-in-roles/integration#logic-app-contributor",
            f"{MS}/azure/logic-apps/authenticate-with-managed-identity",
            f"{BH}/az-logic-app-contributor",
            f"{ATTACK}/T1078/004/",
        ),
        _exec_takeover("logic_app"),
    ),
    Rule(
        "R25",
        "VM scale set Run Command / extension: takes over its managed identity",
        ("T1651", "T1078.004"),
        (
            f"{MS}/azure/role-based-access-control/permissions/compute",
            f"{MS}/azure/virtual-machines/run-command-overview",
            "https://microsoft.github.io/Azure-Threat-Research-Matrix/Execution/AZT301/AZT301",
            "https://www.netspi.com/blog/technical-blog/adversary-simulation/"
            "7-ways-to-execute-command-on-azure-virtual-machine-virtual-machine-scale-sets/",
            f"{MS}/entra/identity/managed-identities-azure-resources/how-managed-identities-work-vm",
            f"{ATTACK}/T1651/",
        ),
        _exec_takeover("vmss"),
    ),
    Rule(
        "R26",
        "Exec into a container instance: takes over its managed identity (Linux containers)",
        ("T1609", "T1078.004"),
        (
            f"{MS}/azure/role-based-access-control/permissions/containers",
            f"{MS}/azure/container-instances/container-instances-exec",
            f"{MS}/azure/container-instances/container-instances-managed-identity",
            f"{ATTACK}/T1609/",
        ),
        _exec_takeover("container_group"),
    ),
    Rule(
        "R27",
        "AKS command invoke: takes over the nodes' kubelet identity via IMDS (medium confidence)",
        ("T1609", "T1552.005"),
        (
            f"{MS}/azure/role-based-access-control/permissions/containers",
            f"{MS}/azure/aks/access-private-cluster",
            "https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/AZT601/AZT601-2",
            "https://cymulate.com/blog/aks-runcommand-token-theft-cross-cluster-lateral-movement/",
            f"{ATTACK}/T1552/005/",
        ),
        _exec_takeover("aks"),
    ),
    Rule(
        "R29",
        "API Management policy write: a policy gets tokens of the APIM managed identity",
        ("T1528", "T1078.004"),
        (
            f"{MS}/azure/api-management/authentication-managed-identity-policy",
            f"{MS}/azure/role-based-access-control/permissions/integration",
            f"{ATTACK}/T1528/",
        ),
        _exec_takeover("apim"),
    ),
    Rule(
        "R20",
        "Reads Key Vault secrets (credentials stored there)",
        ("T1555.006",),
        (
            f"{MS}/azure/role-based-access-control/permissions/security",
            f"{BH}/az-get-secrets",
            f"{ATTACK}/T1555/006/",
        ),
        _direct("CAN_READ_SECRET"),
    ),
    Rule(
        "R21",
        "Reads storage account data (blobs, account keys, SAS)",
        ("T1530",),
        (f"{MS}/azure/role-based-access-control/permissions/storage", f"{ATTACK}/T1530/"),
        _direct("CAN_READ_DATA"),
    ),
    Rule(
        "R22",
        "Key Vault secret holds a principal's credential: who reads the vault signs in as it",
        ("T1555.006", "T1078.004"),
        (
            f"{MS}/azure/key-vault/secrets/about-secrets",
            f"{BH}/az-get-secrets",
            f"{ATTACK}/T1555/006/",
            f"{ATTACK}/T1078/004/",
        ),
        m_stored_credential,
    ),
]


def find_paths(g: Graph) -> list[AttackPath]:
    paths = []
    for rule in RULES:
        for target, steps in rule.match(g):
            paths.append(
                AttackPath(
                    rule_id=rule.id,
                    title=rule.title,
                    entry=steps[0].src,
                    target=target,
                    steps=steps,
                    techniques=list(rule.techniques),
                    sources=list(rule.sources),
                )
            )
    return paths
