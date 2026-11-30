from pathlib import Path

import pytest

from cloudthreat.graph.build import build_graph
from cloudthreat.parsers.terraform_hcl import parse_dir
from cloudthreat.paths import find_chains
from cloudthreat.remediate import STRIDE, remediate, stride
from cloudthreat.rules import RULES, find_paths

ROOT = Path(__file__).parents[1]
AZUREGOAT = ROOT / "labs" / "azuregoat"
UAI = "azurerm_user_assigned_identity.user_id"
needs_lab = pytest.mark.skipif(
    not (AZUREGOAT / "main.tf").exists(), reason="labs submodules not checked out"
)


def scan(path: Path):  # type: ignore[no-untyped-def]
    inv = parse_dir(path)
    g = build_graph(inv)
    return inv, g, find_chains(g, find_paths(g))


def test_every_rule_has_a_stride_category() -> None:
    assert {r.id for r in RULES} <= set(STRIDE)


@needs_lab
def test_stride_per_attacked_component() -> None:
    _, _, chains = scan(AZUREGOAT)
    threats = {t.node: t for t in stride(chains)}
    assert threats[UAI].categories == ["Elevation of privilege", "Spoofing"]
    assert threats[UAI].rules == ["R23"]
    assert threats["azurerm_storage_account.storage_account"].categories == [
        "Information disclosure"
    ]


@needs_lab
def test_fixes_are_verified_by_a_new_scan_and_leave_the_source_alone() -> None:
    main_tf = AZUREGOAT / "main.tf"
    before = main_tf.read_text(encoding="utf-8")
    inv, g, chains = scan(AZUREGOAT)
    fixes = remediate(AZUREGOAT, inv, g, chains)
    assert main_tf.read_text(encoding="utf-8") == before
    best = fixes[0]
    assert best.remove == "azurerm_role_assignment.az_role_assgn_identity"  # the Owner role
    assert (UAI, "data.azurerm_subscription.primary") in best.breaks
    assert best.diff.startswith("--- a/main.tf\n+++ b/main.tf\n")
    assert '-resource "azurerm_role_assignment" "az_role_assgn_identity" {' in best.diff
    assert all(f.breaks for f in fixes)  # a block whose removal breaks nothing is not a fix


def test_no_chain_no_fix(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'resource "azurerm_resource_group" "rg" {\n  name = "rg"\n}\n'
    )
    inv, g, chains = scan(tmp_path)
    assert remediate(tmp_path, inv, g, chains) == [] and stride(chains) == []


@needs_lab
def test_files_are_relative_to_the_root_whatever_the_cwd(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.chdir(ROOT)
    assert {r.file for r in parse_dir(Path("labs/azuregoat")).resources} == {"main.tf"}


def test_fix_on_a_minimal_project(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        """data "azurerm_subscription" "sub" {}

resource "azurerm_user_assigned_identity" "app" {
  name = "app"
}

resource "azurerm_role_assignment" "owner" {
  principal_id         = azurerm_user_assigned_identity.app.principal_id
  role_definition_name = "Owner"
  scope                = data.azurerm_subscription.sub.id
}
"""
    )
    inv, g, chains = scan(tmp_path)
    assert [(c.entry, c.target) for c in chains] == [
        ("azurerm_user_assigned_identity.app", "data.azurerm_subscription.sub")
    ]
    (fix,) = remediate(tmp_path, inv, g, chains)
    assert fix.remove == "azurerm_role_assignment.owner" and fix.chains_left == 0
    assert '-  role_definition_name = "Owner"' in fix.diff
    assert stride(chains)[0].categories == ["Elevation of privilege"]
