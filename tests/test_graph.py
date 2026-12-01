from pathlib import Path

import networkx as nx
import pytest

from cloudthreat.graph.build import (
    BUILTIN_ROLES,
    ENTRA,
    INTERNET,
    build_graph,
    builtin_permissions,
    grants,
    role_warnings,
)
from cloudthreat.models import AssignmentKind, Inventory, RoleAssignment
from cloudthreat.parsers.terraform_hcl import parse_dir

FIXTURE = Path(__file__).parent / "fixtures" / "basic"
XMGOAT = Path(__file__).parents[1] / "labs" / "xmgoat" / "scenarios"


@pytest.fixture(scope="module")
def g() -> nx.MultiDiGraph:
    return build_graph(parse_dir(FIXTURE))


def edges(g: nx.MultiDiGraph, src: str, dst: str) -> set[str]:
    return set(g.get_edge_data(src, dst, default={}))


def test_runs_as_managed_identities(g: nx.MultiDiGraph) -> None:
    vm = "azurerm_linux_virtual_machine.vm"
    assert "RUNS_AS" in edges(g, vm, f"{vm}.identity")
    assert "RUNS_AS" in edges(g, vm, "azurerm_user_assigned_identity.uai")


def test_owns_and_application_runs_as_its_service_principal(g: nx.MultiDiGraph) -> None:
    assert "OWNS" in edges(g, "azuread_user.alice", "azuread_application.app")
    assert "RUNS_AS" in edges(g, "azuread_application.app", "azuread_service_principal.app")


def test_has_role_keeps_readable_role_name(g: nx.MultiDiGraph) -> None:
    data = g.get_edge_data(
        "azurerm_user_assigned_identity.uai",
        "azurerm_key_vault.kv",
        key="HAS_ROLE:azurerm_role_assignment.uai_kv",
    )
    assert data["role"] == "custom-reader"
    entra = g.get_edge_data(
        "azuread_service_principal.app",
        ENTRA,
        key="HAS_ROLE:azuread_directory_role_member.app_admin",
    )
    assert entra["role"] == "Application Administrator"


def test_read_only_role_grants_no_capability(g: nx.MultiDiGraph) -> None:
    assert edges(g, "azurerm_user_assigned_identity.uai", "azurerm_key_vault.kv") == {
        "HAS_ROLE:azurerm_role_assignment.uai_kv"
    }


def test_contributor_on_subscription_reaches_every_resource(g: nx.MultiDiGraph) -> None:
    mi = "azurerm_linux_virtual_machine.vm.identity"
    assert "CAN_EXECUTE_CODE" in edges(g, mi, "azurerm_linux_virtual_machine.vm")
    assert "CAN_EXECUTE_CODE" in edges(g, mi, "azurerm_linux_function_app.func")
    assert "CAN_READ_SECRET" in edges(g, mi, "azurerm_key_vault.kv")  # vaults/write
    assert "CAN_READ_DATA" in edges(g, mi, "azurerm_storage_account.sa")  # listkeys


def test_key_vault_access_policy(g: nx.MultiDiGraph) -> None:
    assert "CAN_READ_SECRET" in edges(g, "azuread_service_principal.app", "azurerm_key_vault.kv")


def test_exposure(g: nx.MultiDiGraph) -> None:
    exposed = {v for _, v, k in g.out_edges(INTERNET, keys=True) if k == "EXPOSED_TO_INTERNET"}
    assert "azurerm_linux_function_app.func" in exposed
    assert "azurerm_storage_account.sa" in exposed
    assert "azurerm_key_vault.kv" not in exposed  # network_acls default_action = Deny
    assert "azurerm_linux_virtual_machine.vm" not in exposed  # no public IP


def test_unresolved_assignment_adds_no_edge(g: nx.MultiDiGraph) -> None:
    assert not any(
        d.get("via") == "azurerm_role_assignment.from_var" for *_, d in g.edges(data=True)
    )


@pytest.mark.skipif(not XMGOAT.exists(), reason="labs submodules not checked out")
def test_xmgoat_scenario_1_chain() -> None:
    g = build_graph(parse_dir(XMGOAT / "scenario_1"))
    # capability edges only: HAS_ROLE alone must not create a path
    caps = nx.DiGraph((u, v) for u, v, k in g.edges(keys=True) if k != "HAS_ROLE")
    path = nx.shortest_path(caps, "azuread_user.user", "azurerm_storage_account.main")
    assert path == [
        "azuread_user.user",  # OWNS the service principal directly
        "azuread_service_principal.scenario1SPN",
        "azurerm_linux_virtual_machine.main",
        "azurerm_user_assigned_identity.uai",
        "azurerm_storage_account.main",
    ]


def test_role_warnings_flags_unknown_builtin_roles() -> None:
    assert role_warnings(parse_dir(FIXTURE)) == []  # every fixture role is known
    unknown = RoleAssignment(
        address="azurerm_role_assignment.backup",
        kind=AssignmentKind.AZURE_RBAC,
        principal="p",
        role="Not A Built-in Role",
        scope="s",
    )
    (w,) = role_warnings(
        Inventory(resources=[], identities=[], role_assignments=[unknown], unresolved=[])
    )
    assert "Not A Built-in Role" in w and "azurerm_role_assignment.backup" in w


def test_key_vault_secret_holding_a_credential(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        """
resource "azuread_user" "u" {
  user_principal_name = "u@example.onmicrosoft.com"
}
resource "azuread_application" "a" {
  display_name = "a"
}
resource "azuread_service_principal" "a" {
  client_id = azuread_application.a.client_id
}
resource "azuread_application_password" "a" {
  application_id = azuread_application.a.id
}
resource "azuread_service_principal_password" "s" {
  service_principal_id = azuread_service_principal.a.id
}
resource "azurerm_key_vault" "kv" {
  name = "kv"
}
resource "azurerm_key_vault" "kv2" {
  name = "kv2"
}
resource "azurerm_key_vault_secret" "pw" {
  value        = azuread_user.u.password
  key_vault_id = azurerm_key_vault.kv.id
}
resource "azurerm_key_vault_secret" "app" {
  value        = azuread_application_password.a.value
  key_vault_id = azurerm_key_vault.kv.id
}
resource "azurerm_key_vault_secret" "sp" {
  value        = azuread_service_principal_password.s.value
  key_vault_id = azurerm_key_vault.kv2.id
}
resource "azurerm_key_vault_secret" "name_only" {
  value        = azuread_user.u.display_name
  key_vault_id = azurerm_key_vault.kv.id
}
"""
    )
    g = build_graph(parse_dir(tmp_path))
    held = {(u, v) for u, v, k in g.edges(keys=True) if k == "STORES_CREDENTIAL_OF"}
    assert held == {
        ("azurerm_key_vault.kv", "azuread_user.u"),  # user password
        ("azurerm_key_vault.kv", "azuread_service_principal.a"),  # application password
        ("azurerm_key_vault.kv2", "azuread_service_principal.a"),  # SP password
    }  # a display name is not a credential


def test_builtin_role_catalogue_from_microsoft_docs() -> None:
    assert len(BUILTIN_ROLES) > 400  # full catalogue, not a hand-picked table
    assert BUILTIN_ROLES["owner"] == (["*"], [])
    contributor = BUILTIN_ROLES["contributor"]
    assert not grants("Microsoft.Authorization/roleAssignments/write", *contributor)
    assert grants(
        "Microsoft.Authorization/roleAssignments/write",
        *BUILTIN_ROLES["role based access control administrator"],
    )
    # data actions are kept, prefixed: Key Vault Secrets User reads secret values
    assert grants(
        "data:Microsoft.KeyVault/vaults/secrets/getSecret/action",
        *BUILTIN_ROLES["key vault secrets user"],
    )


def test_role_by_guid_or_role_definition_data_source(tmp_path: Path) -> None:
    owner_guid = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
    assert builtin_permissions(owner_guid) == (["*"], [])
    (tmp_path / "main.tf").write_text(
        f"""
resource "azuread_user" "u" {{
  user_principal_name = "u@example.onmicrosoft.com"
}}
resource "azurerm_storage_account" "sa" {{
  name = "sa"
}}
data "azurerm_role_definition" "reader" {{
  name = "Storage Blob Data Reader"
}}
data "azurerm_role_definition" "custom" {{
  name = "Not A Built-in Role"
}}
resource "azurerm_role_assignment" "by_guid" {{
  principal_id       = azuread_user.u.object_id
  role_definition_id = "/providers/Microsoft.Authorization/roleDefinitions/{owner_guid}"
  scope              = azurerm_storage_account.sa.id
}}
resource "azurerm_role_assignment" "by_data" {{
  principal_id       = azuread_user.u.object_id
  role_definition_id = data.azurerm_role_definition.reader.id
  scope              = azurerm_storage_account.sa.id
}}
resource "azurerm_role_assignment" "unknown" {{
  principal_id       = azuread_user.u.object_id
  role_definition_id = data.azurerm_role_definition.custom.id
  scope              = azurerm_storage_account.sa.id
}}
"""
    )
    inv = parse_dir(tmp_path)
    g = build_graph(inv)
    actions = {
        d["via"]: d["actions"]
        for _, _, k, d in g.edges(keys=True, data=True)
        if k.startswith("HAS_ROLE")
    }
    assert actions["azurerm_role_assignment.by_guid"] == ["*"]
    assert actions["azurerm_role_assignment.by_data"]  # Storage Blob Data Reader permissions
    (w,) = role_warnings(inv)  # the unknown role is reported, not silently ignored
    assert "azurerm_role_assignment.unknown" in w
    assert ("azuread_user.u", "azurerm_storage_account.sa", "CAN_READ_DATA") in g.edges(keys=True)


def test_actions_never_grant_data_actions() -> None:
    from cloudthreat.graph.build import DATA, builtin_permissions, grants

    blob = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"
    reader = builtin_permissions("Reader")
    owner = builtin_permissions("Storage Blob Data Owner")
    assert reader and owner
    assert not grants(DATA + blob, *reader)  # */read is an Action
    assert grants(DATA + blob, *owner)
    assert not grants("Microsoft.Storage/storageAccounts/listkeys/action", *reader)
