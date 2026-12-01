import importlib.util
from pathlib import Path

import pytest
import yaml

from cloudthreat.graph.build import build_graph
from cloudthreat.parsers.terraform_hcl import parse_dir
from cloudthreat.paths import find_chains
from cloudthreat.rules import find_paths

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("obf", ROOT / "scripts" / "obfuscate_lab.py")
assert spec and spec.loader
obf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(obf)
XMGOAT = ROOT / "labs" / "xmgoat" / "scenarios"
GROUND_TRUTH = yaml.safe_load((ROOT / "ground_truth" / "xmgoat.yaml").read_text())


def test_labels_and_references_are_renamed(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "main.tf").write_text(
        'data "azurerm_subscription" "current" {}\n'
        'resource "azurerm_user_assigned_identity" "run-command-on-vm" {}\n'
        'resource "azurerm_user_assigned_identity" "run-command" {}\n'
        'resource "azurerm_role_assignment" "a" {\n'
        "  scope        = data.azurerm_subscription.current.id\n"
        "  principal_id = azurerm_user_assigned_identity.run-command-on-vm.principal_id\n"
        "}\n"
    )
    mapping = obf.obfuscate(src, tmp_path / "dst")
    text = (tmp_path / "dst" / "main.tf").read_text()
    assert "run-command" not in text and "current" not in text
    assert "azurerm_user_assigned_identity.n02.principal_id" in text
    assert "data.azurerm_subscription.n01.id" in text
    assert obf.rename("azurerm_user_assigned_identity.run-command-on-vm.identity", mapping) == (
        "azurerm_user_assigned_identity.n02.identity"
    )


@pytest.mark.skipif(not XMGOAT.exists(), reason="labs submodules not checked out")
@pytest.mark.parametrize("scenario", sorted(GROUND_TRUTH["scenarios"]))
def test_xmgoat_ground_truth_survives_obfuscation(scenario: str, tmp_path: Path) -> None:
    mapping = obf.obfuscate(XMGOAT / scenario, tmp_path)
    g = build_graph(parse_dir(tmp_path))
    found = {
        (tuple([c.entry] + [link.target for link in c.links]), tuple(x.rule_id for x in c.links))
        for c in find_chains(g, find_paths(g))
    }
    for expected in GROUND_TRUTH["scenarios"][scenario]["paths"]:
        nodes = tuple(obf.rename(n, mapping) for n in expected["nodes"])
        assert (nodes, tuple(expected["rules"])) in found
