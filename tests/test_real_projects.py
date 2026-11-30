"""Real-world Terraform split into local modules: microsoft/physical-ai-toolchain (MIT),
pinned in labs/. Checks the parser reads the modules; there is no attack ground truth here,
the chains found are the access the project grants on purpose."""

from pathlib import Path

import pytest

from cloudthreat.graph.build import build_graph, role_warnings
from cloudthreat.parsers.terraform_hcl import parse_dir
from cloudthreat.paths import find_chains
from cloudthreat.rules import find_paths

PAT = Path(__file__).parents[1] / "labs" / "physical-ai-toolchain" / "infrastructure" / "terraform"


@pytest.mark.skipif(not PAT.exists(), reason="labs submodules not checked out")
def test_physical_ai_toolchain_modules() -> None:
    inv = parse_dir(PAT)
    in_modules = [r for r in inv.resources if r.address.startswith("module.")]
    assert len(in_modules) >= 140  # 148 at the pinned commit; 5 before modules were followed
    assert role_warnings(inv) == []
    g = build_graph(inv)
    chains = {(c.entry, c.target) for c in find_chains(g, find_paths(g))}
    assert (
        "module.platform.azurerm_user_assigned_identity.ml",
        "module.platform.azurerm_key_vault.main",
    ) in chains  # identity input of a module role assignment followed
