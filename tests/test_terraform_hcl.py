from pathlib import Path

import pytest

from cloudthreat.models import AssignmentKind, IdentityKind, Inventory, RoleAssignment
from cloudthreat.parsers.terraform_hcl import parse_dir

FIXTURE = Path(__file__).parent / "fixtures" / "basic"
XMGOAT = Path(__file__).parents[1] / "labs" / "xmgoat" / "scenarios"


@pytest.fixture(scope="module")
def inv() -> Inventory:
    return parse_dir(FIXTURE)


def _assignment(inv: Inventory, address: str) -> RoleAssignment:
    return next(a for a in inv.role_assignments if a.address == address)


def test_resources_and_quotes_stripped(inv: Inventory) -> None:
    addresses = {r.address for r in inv.resources}
    assert "data.azurerm_subscription.current" in addresses
    assert "azurerm_key_vault.kv" in addresses
    alice = next(r for r in inv.resources if r.address == "azuread_user.alice")
    assert alice.attributes["display_name"] == "Alice"


def test_identities(inv: Inventory) -> None:
    kinds = {i.address: i.kind for i in inv.identities}
    assert kinds["azuread_user.alice"] is IdentityKind.USER
    assert kinds["azuread_service_principal.app"] is IdentityKind.SERVICE_PRINCIPAL
    assert kinds["azurerm_linux_virtual_machine.vm.identity"] is IdentityKind.SYSTEM_ASSIGNED
    uai = next(i for i in inv.identities if i.address == "azurerm_user_assigned_identity.uai")
    assert uai.attached_to == ["azurerm_linux_virtual_machine.vm"]


def test_rbac_custom_role_via_user_assigned_identity(inv: Inventory) -> None:
    a = _assignment(inv, "azurerm_role_assignment.uai_kv")
    assert a.kind is AssignmentKind.AZURE_RBAC
    assert a.principal == "azurerm_user_assigned_identity.uai"
    assert a.role == "azurerm_role_definition.reader"
    assert a.scope == "azurerm_key_vault.kv"


def test_rbac_builtin_role_via_system_identity(inv: Inventory) -> None:
    a = _assignment(inv, "azurerm_role_assignment.vm_sub")
    assert a.principal == "azurerm_linux_virtual_machine.vm.identity"
    assert a.role == "Contributor"
    assert a.scope == "data.azurerm_subscription.current"


def test_entra_directory_role(inv: Inventory) -> None:
    a = _assignment(inv, "azuread_directory_role_member.app_admin")
    assert a.kind is AssignmentKind.ENTRA_ROLE
    assert a.principal == "azuread_service_principal.app"
    assert a.role == "azuread_directory_role.admin"
    assert a.scope == "/"


def test_graph_app_role_keeps_permission_name(inv: Inventory) -> None:
    a = _assignment(inv, "azuread_app_role_assignment.graph_perm")
    assert a.kind is AssignmentKind.APP_ROLE
    assert a.principal == "azuread_service_principal.app"
    assert a.role == "RoleManagement.ReadWrite.Directory"
    assert a.scope == "azuread_service_principal.msgraph"


def test_unresolved_is_reported_not_guessed(inv: Inventory) -> None:
    assert _assignment(inv, "azurerm_role_assignment.from_var").principal is None
    assert "azurerm_role_assignment.from_var.principal_id: ${var.principal}" in inv.unresolved
    assert (
        "azurerm_storage_account.sa.resource_group_name: azurerm_resource_group.elsewhere"
        in inv.unresolved
    )


def test_invalid_hcl_names_the_file(tmp_path: Path) -> None:
    (tmp_path / "bad.tf").write_text('resource "x" {', encoding="utf-8")
    with pytest.raises(ValueError, match="bad.tf"):
        parse_dir(tmp_path)


@pytest.mark.skipif(not XMGOAT.exists(), reason="labs submodules not checked out")
def test_xmgoat_scenario_1() -> None:
    inv = parse_dir(XMGOAT / "scenario_1")
    rbac = {a.address: a for a in inv.role_assignments}
    vm = rbac["azurerm_role_assignment.run-command-on-linux-vm"]
    assert vm.principal == "azuread_service_principal.scenario1SPN"
    assert vm.role == "azurerm_role_definition.run-command-on-vm"
    assert vm.scope == "azurerm_linux_virtual_machine.main"
    blobs = rbac["azurerm_role_assignment.read-blobs"]
    assert blobs.principal == "azurerm_user_assigned_identity.uai"
    assert blobs.scope == "azurerm_storage_account.main"


def test_local_modules_are_followed(tmp_path: Path) -> None:
    mod = tmp_path / "modules" / "vault"
    mod.mkdir(parents=True)
    (tmp_path / "main.tf").write_text(
        """
resource "azuread_user" "alice" {
  user_principal_name = "alice@example.onmicrosoft.com"
}
module "vault" {
  source    = "./modules/vault"
  reader_id = azuread_user.alice.object_id
}
module "remote" {
  source = "Azure/naming/azurerm"
}
resource "azurerm_role_assignment" "kv_admin" {
  principal_id         = azuread_user.alice.object_id
  role_definition_name = "Key Vault Administrator"
  scope                = module.vault.vault_id
}
"""
    )
    (mod / "main.tf").write_text(
        """
variable "reader_id" {}
resource "azurerm_key_vault" "kv" {
  name = "kv"
}
resource "azurerm_role_assignment" "reader" {
  principal_id         = var.reader_id
  role_definition_name = "Key Vault Secrets User"
  scope                = azurerm_key_vault.kv.id
}
output "vault_id" {
  value = azurerm_key_vault.kv.id
}
"""
    )
    inv = parse_dir(tmp_path)
    kv = "module.vault.azurerm_key_vault.kv"
    assert {r.address: r.file for r in inv.resources}[kv] == "modules/vault/main.tf"
    by_addr = {a.address: a for a in inv.role_assignments}
    reader = by_addr["module.vault.azurerm_role_assignment.reader"]
    assert (reader.principal, reader.scope) == ("azuread_user.alice", kv)  # input var followed
    assert by_addr["azurerm_role_assignment.kv_admin"].scope == kv  # module output followed
    assert any(u.startswith("module.remote: remote module source") for u in inv.unresolved)


def test_heredoc_end_marker_with_trailing_spaces(tmp_path: Path) -> None:
    # AzureGoat main.tf: "EOF " made python-hcl2 swallow the following blocks silently
    tf = "\n".join(
        [
            'resource "null_resource" "a" {',
            '  provisioner "local-exec" {',
            "    command = <<EOF",
            "echo hi",
            "EOF   ",
            "  }",
            "}",
            'resource "azuread_user" "u" {',
            '  user_principal_name = "u@example.onmicrosoft.com"',
            "}",
            'resource "null_resource" "b" {',
            '  provisioner "local-exec" {',
            "    command = <<EOF",
            "echo bye",
            "EOF",
            "  }",
            "}",
        ]
    )
    (tmp_path / "main.tf").write_text(tf + "\n")
    inv = parse_dir(tmp_path)
    assert {r.address for r in inv.resources} == {
        "null_resource.a",
        "azuread_user.u",
        "null_resource.b",
    }
    assert not [u for u in inv.unresolved if u.startswith("parser: ")]


def test_lost_blocks_are_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import cloudthreat.parsers.terraform_hcl as mod

    (tmp_path / "main.tf").write_text('resource "azuread_user" "u" {\n}\n')
    monkeypatch.setattr(mod.hcl2, "loads", lambda text: {})  # a parser that drops everything
    (warning,) = [u for u in parse_dir(tmp_path).unresolved if u.startswith("parser: ")]
    assert "main.tf: 1 resource/data block(s)" in warning
