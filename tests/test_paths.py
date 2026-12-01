from pathlib import Path

import networkx as nx
import pytest
import yaml

from cloudthreat.graph.build import build_graph
from cloudthreat.models import AttackPath, Finding, PathStep, Severity
from cloudthreat.parsers.terraform_hcl import parse_dir
from cloudthreat.paths import find_chains, prioritize
from cloudthreat.rules import AZURE_ROOT, GLOBAL_ADMIN, find_paths

ROOT = Path(__file__).parents[1]
FIXTURE = Path(__file__).parent / "fixtures" / "basic"
XMGOAT = ROOT / "labs" / "xmgoat" / "scenarios"
GROUND_TRUTH = yaml.safe_load((ROOT / "ground_truth" / "xmgoat.yaml").read_text())


def chains_of(path: Path) -> list:
    g = build_graph(parse_dir(path))
    return find_chains(g, find_paths(g))


def nodes(chain) -> list[str]:
    return [chain.entry] + [link.target for link in chain.links]


def test_fixture_chains_go_from_entry_to_jewel() -> None:
    by_target = {c.target: c for c in chains_of(FIXTURE) if c.entry == "azuread_user.alice"}
    # alice owns the app -> its SP holds RoleManagement.ReadWrite.Directory -> Global Admin -> root
    assert [link.rule_id for link in by_target[GLOBAL_ADMIN].links] == ["R17", "R14"]
    assert [link.rule_id for link in by_target[AZURE_ROOT].links] == ["R17", "R14", "R13"]
    assert by_target[AZURE_ROOT].techniques[0] == "T1098.001"  # path order, no duplicates
    assert [link.rule_id for link in by_target["azurerm_key_vault.kv"].links] == ["R17", "R20"]


def test_r15_is_chained_through_r14() -> None:
    from cloudthreat.models import AttackPath

    link = AttackPath(
        rule_id="R15",
        title="",
        entry="sp",
        target="graph_permission:RoleManagement.ReadWrite.Directory",
        steps=[],
        techniques=[],
        sources=[],
    )
    (c, root) = sorted(
        find_chains(nx.MultiDiGraph(), [link]), key=lambda c: c.target != GLOBAL_ADMIN
    )
    assert [x.rule_id for x in c.links] == ["R15", "R14"] and c.target == GLOBAL_ADMIN
    assert [x.rule_id for x in root.links] == ["R15", "R14", "R13"]


def test_prioritize_puts_path_findings_first() -> None:
    chains = [c for c in chains_of(FIXTURE) if c.target == "azurerm_key_vault.kv"]
    f = [
        Finding(scanner="trivy", rule_id="A", severity=Severity.CRITICAL, node_id="x", message=""),
        Finding(
            scanner="checkov",
            rule_id="B",
            severity=Severity.UNKNOWN,
            node_id="azurerm_key_vault.kv",
            message="",
        ),
    ]
    out = prioritize(f, chains)
    assert [x.rule_id for x in out] == ["B", "A"] and out[0].on_attack_path


@pytest.mark.skipif(not XMGOAT.exists(), reason="labs submodules not checked out")
@pytest.mark.parametrize("scenario", sorted(GROUND_TRUTH["scenarios"]))
def test_xmgoat_ground_truth(scenario: str) -> None:
    found = {
        (tuple(nodes(c)), tuple(link.rule_id for link in c.links))
        for c in chains_of(XMGOAT / scenario)
    }
    for expected in GROUND_TRUTH["scenarios"][scenario]["paths"]:
        assert (tuple(expected["nodes"]), tuple(expected["rules"])) in found


def test_implied_links_need_a_reached_capability() -> None:
    assert find_chains(nx.MultiDiGraph(), []) == []


def _link(u: str, v: str, rule: str) -> AttackPath:
    step = PathStep(src=u, dst=v, edge="TEST")
    return AttackPath(
        rule_id=rule, title=rule, entry=u, target=v, steps=[step], techniques=[], sources=[]
    )


def test_cycle_without_outside_entry_still_yields_chains() -> None:
    g = nx.MultiDiGraph()
    g.add_node("sub", type="azurerm_storage_account")
    links = [_link("vm", "uai", "R23"), _link("uai", "vm", "R18"), _link("uai", "sub", "R10")]
    chains = find_chains(g, links)
    assert {(c.entry, c.target) for c in chains} == {("vm", "sub"), ("uai", "sub")}


def test_group_member_and_owner_hold_the_group_roles(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'data "azuread_client_config" "current" {}\n'
        'resource "azuread_user" "u" {}\n'
        'resource "azurerm_storage_account" "st" {}\n'
        'resource "azuread_group" "g" {\n'
        "  owners  = [data.azuread_client_config.current.object_id]\n"
        "  members = [for x in [azuread_user.u] : x.object_id]\n"
        "}\n"
        'resource "azurerm_role_assignment" "r" {\n'
        "  scope                = azurerm_storage_account.st.id\n"
        '  role_definition_name = "Storage Blob Data Reader"\n'
        "  principal_id         = azuread_group.g.object_id\n"
        "}\n"
    )
    found = {(c.entry, c.target): [x.rule_id for x in c.links] for c in chains_of(tmp_path)}
    jewel = "azurerm_storage_account.st"
    assert found[("azuread_user.u", jewel)] == ["R28", "R21"]
    assert found[("data.azuread_client_config.current", jewel)] == ["R28", "R21"]
