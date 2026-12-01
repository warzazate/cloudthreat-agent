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


def _write(tmp_path: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    return tmp_path


UAI = """
resource "azurerm_user_assigned_identity" "app" {
  name = "id"
}
"""


def test_for_each_over_a_literal_local_map_gives_one_assignment_per_key(tmp_path: Path) -> None:
    tf = (
        UAI
        + """
locals {
  roles = { admin = "Owner", ops = "Reader" }
}
resource "azurerm_role_assignment" "app" {
  for_each             = local.roles
  scope                = "/subscriptions/x"
  role_definition_name = each.value
  principal_id         = azurerm_user_assigned_identity.app.principal_id
}
"""
    )
    inv = parse_dir(_write(tmp_path, {"main.tf": tf}))
    got = {(a.address, a.role) for a in inv.role_assignments}
    assert got == {
        ('azurerm_role_assignment.app["admin"]', "Owner"),
        ('azurerm_role_assignment.app["ops"]', "Reader"),
    }
    assert not [u for u in inv.unresolved if "role_definition_name" in u]


VAR_TF = (
    UAI
    + """
variable "grant" {
  default = true
}
variable "role" {
  default = "Owner"
}
resource "azurerm_role_assignment" "ci" {
  count                = var.grant ? 1 : 0
  scope                = "/subscriptions/x"
  role_definition_name = var.role
  principal_id         = azurerm_user_assigned_identity.app.principal_id
}
"""
)


def test_variable_default_and_count_are_evaluated(tmp_path: Path) -> None:
    inv = parse_dir(_write(tmp_path, {"main.tf": VAR_TF}))
    assert [(a.address, a.role) for a in inv.role_assignments] == [
        ("azurerm_role_assignment.ci", "Owner")
    ]


def test_tfvars_override_defaults_and_count_zero_drops_the_block(tmp_path: Path) -> None:
    files = {"main.tf": VAR_TF, "terraform.tfvars": 'role = "Contributor"\n'}
    assert parse_dir(_write(tmp_path, files)).role_assignments[0].role == "Contributor"
    (tmp_path / "z.auto.tfvars").write_text("grant = false\n")
    assert parse_dir(tmp_path).role_assignments == []


def test_unknown_variable_stays_unresolved(tmp_path: Path) -> None:
    tf = VAR_TF.replace('variable "role" {\n  default = "Owner"\n}', 'variable "role" {}')
    inv = parse_dir(_write(tmp_path, {"main.tf": tf}))
    assert inv.role_assignments[0].role is None
    assert any("role_definition_name" in u for u in inv.unresolved)


def test_variable_values_never_land_outside_role_assignments(tmp_path: Path) -> None:
    tf = """
variable "pw" {}
resource "azurerm_linux_virtual_machine" "vm" {
  admin_password = var.pw
}
"""
    files = {"main.tf": tf, "terraform.tfvars": 'pw = "s3cret"\n'}
    inv = parse_dir(_write(tmp_path, files))
    assert inv.resources[0].attributes["admin_password"] == "${var.pw}"  # noqa: S105
    assert "s3cret" not in inv.model_dump_json()


def test_module_arguments_set_variables_only_when_literal(tmp_path: Path) -> None:
    (tmp_path / "m").mkdir()
    (tmp_path / "m" / "main.tf").write_text(VAR_TF.replace('default = "Owner"', ""))
    root = """
resource "random_string" "r" {
  length = 4
}
module "a" {
  source = "./m"
  role   = random_string.r.result
}
module "b" {
  source = "./m"
  role   = "Contributor"
}
"""
    inv = parse_dir(_write(tmp_path, {"main.tf": root}))
    roles = {a.address: a.role for a in inv.role_assignments}
    assert roles == {
        "module.a.azurerm_role_assignment.ci": "random_string.r",  # a reference, as before
        "module.b.azurerm_role_assignment.ci": "Contributor",
    }


def test_deployer_principal_and_optional_principal(tmp_path: Path) -> None:
    # azd template shape (Azure-Samples): the deployer and an optional user get a role
    (tmp_path / "main.tf").write_text(
        'data "azurerm_client_config" "current" {}\n'
        'variable "principal_id" {\n  default = ""\n}\n'
        'resource "azurerm_storage_account" "st" {}\n'
        'resource "azurerm_role_assignment" "deployer" {\n'
        "  scope                = azurerm_storage_account.st.id\n"
        '  role_definition_name = "Storage Blob Data Owner"\n'
        "  principal_id         = data.azurerm_client_config.current.object_id\n"
        "}\n"
        'resource "azurerm_role_assignment" "user" {\n'
        '  count                = var.principal_id != "" ? 1 : 0\n'
        "  scope                = azurerm_storage_account.st.id\n"
        '  role_definition_name = "Storage Blob Data Owner"\n'
        "  principal_id         = var.principal_id\n"
        "}\n"
        'resource "azurerm_role_assignment" "by_id" {\n'
        "  scope              = azurerm_storage_account.st.id\n"
        '  role_definition_id = "/subscriptions/'
        '${data.azurerm_client_config.current.subscription_id}/x"\n'
        "  principal_id       = data.azurerm_client_config.current.object_id\n"
        "}\n"
    )
    got = {a.address: a for a in parse_dir(tmp_path).role_assignments}
    assert got["azurerm_role_assignment.deployer"].principal == "data.azurerm_client_config.current"
    assert "azurerm_role_assignment.user" not in got  # count = 0: default principal_id is ""
    assert got["azurerm_role_assignment.by_id"].role is None  # client_config is not a role


def test_ternary_on_known_variable_keeps_only_its_branch(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'variable "existing" { default = "" }\n'
        'data "azurerm_user_assigned_identity" "old" { name = "x" }\n'
        'resource "azurerm_user_assigned_identity" "new" {}\n'
        'resource "azurerm_storage_account" "st" {}\n'
        "locals {\n"
        '  pid = var.existing != "" ? (length(data.azurerm_user_assigned_identity.old.id) > 0'
        " ? data.azurerm_user_assigned_identity.old.principal_id : null)"
        " : azurerm_user_assigned_identity.new.principal_id\n"
        "}\n"
        'resource "azurerm_role_assignment" "r" {\n'
        "  scope                = azurerm_storage_account.st.id\n"
        '  role_definition_name = "Reader"\n'
        "  principal_id         = local.pid\n"
        "}\n"
    )
    (a,) = parse_dir(tmp_path).role_assignments
    assert a.principal == "azurerm_user_assigned_identity.new"


def test_local_module_object_attribute_is_the_module_output(tmp_path: Path) -> None:
    mod = tmp_path / "m"
    mod.mkdir()
    (mod / "main.tf").write_text(
        'resource "azurerm_storage_account" "st" {}\n'
        'output "id" { value = azurerm_storage_account.st.id }\n'
    )
    (tmp_path / "main.tf").write_text(
        'variable "existing" { default = "" }\n'
        'module "m" {\n  count  = 1\n  source = "./m"\n}\n'
        'resource "azurerm_user_assigned_identity" "u" {}\n'
        'locals { st = var.existing != "" ? null : module.m[0] }\n'
        'resource "azurerm_role_assignment" "r" {\n'
        "  scope                = local.st.id\n"
        '  role_definition_name = "Reader"\n'
        "  principal_id         = azurerm_user_assigned_identity.u.principal_id\n"
        "}\n"
    )
    (a,) = parse_dir(tmp_path).role_assignments
    assert a.scope == "module.m.azurerm_storage_account.st"
