from pathlib import Path

import networkx as nx
import pytest

from cloudthreat.graph.build import ENTRA, build_graph, resource_kind
from cloudthreat.parsers.terraform_hcl import parse_dir
from cloudthreat.rules import (
    AZURE_ROOT,
    GLOBAL_ADMIN,
    GRAPH_ROLE_MANAGEMENT,
    RULES,
    TENANT_APPS,
    find_paths,
)

FIXTURE = Path(__file__).parent / "fixtures" / "basic"
XMGOAT = Path(__file__).parents[1] / "labs" / "xmgoat" / "scenarios"


def found(g: nx.MultiDiGraph, rule: str) -> set[tuple[str, str]]:
    return {(p.entry, p.target) for p in find_paths(g) if p.rule_id == rule}


@pytest.fixture(scope="module")
def g() -> nx.MultiDiGraph:
    return build_graph(parse_dir(FIXTURE))


def test_every_rule_is_sourced() -> None:
    for r in RULES:
        assert any("learn.microsoft.com" in s for s in r.sources), (
            r.id
        )  # what the permission grants
        assert any("bloodhound" in s or "attack.mitre.org" in s for s in r.sources), r.id
        assert r.techniques, r.id


def test_r10_role_assignment_write(g: nx.MultiDiGraph) -> None:
    # User Access Administrator: yes. Contributor (NotActions Microsoft.Authorization/*/Write): no.
    assert found(g, "R10") == {
        ("azurerm_user_assigned_identity.uai", "data.azurerm_subscription.current")
    }


def test_r11_app_admin_reaches_other_service_principals(g: nx.MultiDiGraph) -> None:
    # the only application SP in the fixture is the admin itself: tenant-wide target only
    assert found(g, "R11") == {("azuread_service_principal.app", TENANT_APPS)}
    assert found(_tiny("Application Administrator"), "R11") == {
        ("sp.attacker", "sp.victim"),
        ("sp.attacker", TENANT_APPS),
    }


def test_r14_graph_role_management(g: nx.MultiDiGraph) -> None:
    assert found(g, "R14") == {("azuread_service_principal.app", GLOBAL_ADMIN)}


def test_r17_owner_of_application(g: nx.MultiDiGraph) -> None:
    (p,) = [p for p in find_paths(g) if p.rule_id == "R17"]
    assert [s.edge for s in p.steps] == ["OWNS", "RUNS_AS"]
    assert (p.entry, p.target) == ("azuread_user.alice", "azuread_service_principal.app")


def test_r18_vm_exec_takeover_excludes_self(g: nx.MultiDiGraph) -> None:
    assert found(g, "R18") == {
        ("azurerm_linux_virtual_machine.vm.identity", "azurerm_user_assigned_identity.uai")
    }


def test_r20_r21_direct_access(g: nx.MultiDiGraph) -> None:
    assert ("azuread_service_principal.app", "azurerm_key_vault.kv") in found(g, "R20")
    assert ("azurerm_linux_virtual_machine.vm.identity", "azurerm_storage_account.sa") in found(
        g, "R21"
    )


def _tiny(role: str, assignment: str = "entra_directory_role") -> nx.MultiDiGraph:
    g = nx.MultiDiGraph()
    g.add_node("sp.attacker", type="azuread_service_principal")
    g.add_node("app.victim", type="azuread_application")
    g.add_edge("app.victim", "sp.victim", key="RUNS_AS")
    target = ENTRA if assignment == "entra_directory_role" else "sp.msgraph"
    g.add_edge("sp.attacker", target, key="HAS_ROLE", assignment=assignment, role=role)
    return g


def test_r12_r13_global_admin() -> None:
    g = _tiny("Global Administrator")
    assert found(g, "R12") == {("sp.attacker", GLOBAL_ADMIN)}
    assert found(g, "R13") == {("sp.attacker", AZURE_ROOT)}
    assert found(_tiny("Privileged Role Administrator"), "R13") == set()


def test_r15_r16_graph_permissions() -> None:
    # R15 concludes only the Graph permission it can grant itself; paths.py chains R14 after it
    assert found(_tiny("AppRoleAssignment.ReadWrite.All", "app_role"), "R15") == {
        ("sp.attacker", GRAPH_ROLE_MANAGEMENT)
    }
    assert found(_tiny("Application.ReadWrite.All", "app_role"), "R16") == {
        ("sp.attacker", "sp.victim"),
        ("sp.attacker", TENANT_APPS),
    }


def test_r22_stored_credential() -> None:
    g = nx.MultiDiGraph()
    g.add_edge("kv", "user", key="STORES_CREDENTIAL_OF", via="azurerm_key_vault_secret.s")
    assert found(g, "R22") == {("kv", "user")}


def test_r19_app_service_exec_takeover() -> None:
    g = nx.MultiDiGraph()
    g.add_node("func", type="azurerm_linux_function_app")
    g.add_edge("user", "func", key="CAN_EXECUTE_CODE")
    g.add_edge("func", "mi", key="RUNS_AS")
    assert found(g, "R19") == {("user", "mi")}


@pytest.mark.skipif(not XMGOAT.exists(), reason="labs submodules not checked out")
@pytest.mark.parametrize(
    ("scenario", "rules"),
    [
        (1, {"R17", "R18", "R21"}),
        (2, {"R10", "R20", "R22"}),
        (3, {"R11", "R12", "R13", "R19"}),
        (4, {"R11", "R14", "R19"}),
        (5, {"R17", "R19", "R20", "R21"}),
    ],
)
def test_xmgoat_rules(scenario: int, rules: set[str]) -> None:
    g = build_graph(parse_dir(XMGOAT / f"scenario_{scenario}"))
    assert {p.rule_id for p in find_paths(g)} == rules


def test_r23_automation_runbook_takeover() -> None:
    g = nx.MultiDiGraph()
    g.add_node("aa", type="azurerm_automation_account")
    g.add_edge("vm_mi", "aa", key="CAN_EXECUTE_CODE")
    g.add_edge("aa", "uai", key="RUNS_AS")
    assert found(g, "R23") == {("vm_mi", "uai")}


def test_r24_logic_app_workflow_takeover() -> None:
    g = nx.MultiDiGraph()
    g.add_node("la", type="azurerm_logic_app_workflow")
    g.add_edge("dev", "la", key="CAN_EXECUTE_CODE")
    g.add_edge("la", "uai", key="RUNS_AS")
    assert found(g, "R24") == {("dev", "uai")}


def test_r25_r26_r27_compute_takeovers() -> None:
    g = nx.MultiDiGraph()
    for node, rtype in [
        ("ss", "azurerm_linux_virtual_machine_scale_set"),
        ("aci", "azurerm_container_group"),
        ("aks", "azurerm_kubernetes_cluster"),
    ]:
        g.add_node(node, type=rtype)
        g.add_edge("dev", node, key="CAN_EXECUTE_CODE")
        g.add_edge(node, f"{node}_mi", key="RUNS_AS")
    assert found(g, "R25") == {("dev", "ss_mi")}
    assert found(g, "R26") == {("dev", "aci_mi")}
    assert found(g, "R27") == {("dev", "aks_mi")}
    assert found(g, "R18") == set()  # a scale set is not a VM for R18


def test_r25_r27_from_terraform_with_traps(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        """
resource "azurerm_resource_group" "rg" {
  name = "rg"
}
resource "azurerm_user_assigned_identity" "dev" {
  name = "dev"
}
resource "azurerm_user_assigned_identity" "reader" {
  name = "reader"
}
resource "azurerm_user_assigned_identity" "kubelet" {
  name = "kubelet"
}
resource "azurerm_linux_virtual_machine_scale_set" "ss" {
  name = "ss"
  resource_group_name = azurerm_resource_group.rg.name
  identity {
    type = "SystemAssigned"
  }
}
resource "azurerm_kubernetes_cluster" "aks" {
  name = "aks"
  resource_group_name = azurerm_resource_group.rg.name
  identity {
    type = "SystemAssigned"
  }
  kubelet_identity {
    user_assigned_identity_id = azurerm_user_assigned_identity.kubelet.id
  }
}
resource "azurerm_role_assignment" "dev_contrib" {
  principal_id         = azurerm_user_assigned_identity.dev.principal_id
  role_definition_name = "Contributor"
  scope                = azurerm_resource_group.rg.id
}
resource "azurerm_role_assignment" "reader" {
  principal_id         = azurerm_user_assigned_identity.reader.principal_id
  role_definition_name = "Reader"
  scope                = azurerm_resource_group.rg.id
}
"""
    )
    g = build_graph(parse_dir(tmp_path))
    dev = "azurerm_user_assigned_identity.dev"
    assert found(g, "R25") == {(dev, "azurerm_linux_virtual_machine_scale_set.ss.identity")}
    # kubelet identity only: runCommand does not reach the control-plane identity
    assert found(g, "R27") == {(dev, "azurerm_user_assigned_identity.kubelet")}
    assert all(src != "azurerm_user_assigned_identity.reader" for src, _ in found(g, "R25"))


def test_logic_app_standard_is_an_app_service() -> None:
    assert resource_kind("azurerm_logic_app_standard") == "app"
    assert resource_kind("azurerm_orchestrated_virtual_machine_scale_set") == "vmss"
