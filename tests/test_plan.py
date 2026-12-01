import json
from pathlib import Path

import pytest

from cloudthreat.cli import main
from cloudthreat.parsers.terraform_hcl import parse_dir
from cloudthreat.parsers.terraform_plan import block_of, load_plan, parse_with_plan

FIXTURE = Path(__file__).parent / "fixtures" / "plan_hybrid"
SUB = "/subscriptions/00000000-0000-0000-0000-000000000000"


def test_block_of_drops_instance_keys() -> None:
    assert block_of('module.a[0].azurerm_role_assignment.x["k"]') == (
        "module.a.azurerm_role_assignment.x"
    )


def test_plan_resolves_what_the_parser_cannot() -> None:
    hcl = {a.address: a for a in parse_dir(FIXTURE).role_assignments}
    assert hcl["azurerm_role_assignment.app"].role is None  # for expression: not evaluated
    inv = parse_with_plan(FIXTURE, FIXTURE / "plan.json")
    got = {a.address: a for a in inv.role_assignments}
    app = got['azurerm_role_assignment.app["ops"]']
    assert app.role == "Owner"
    assert app.principal == "azurerm_user_assigned_identity.app"  # reference from the code
    assert "azurerm_role_assignment.app" not in got
    remote = got["module.rbac.azurerm_role_assignment.this"]  # remote module: plan only
    assert (remote.role, remote.scope) == ("User Access Administrator", SUB)
    assert not any("remote module source" in u for u in inv.unresolved)
    assert any("read from the plan only" in u for u in inv.unresolved)


def test_load_plan_reads_a_terraform_test_stream(tmp_path: Path) -> None:
    plan = json.loads((FIXTURE / "plan.json").read_text())
    stream = tmp_path / "test.jsonl"
    events = [{"type": "version"}, {"type": "test_plan", "test_plan": plan}]
    stream.write_text("\n".join(json.dumps(e) for e in events))
    assert load_plan(stream)["resource_changes"] == plan["resource_changes"]
    (tmp_path / "bad.json").write_text("{}")
    with pytest.raises(ValueError):
        load_plan(tmp_path / "bad.json")


def test_stale_plan_block_is_ignored(tmp_path: Path) -> None:
    plan = json.loads((FIXTURE / "plan.json").read_text())
    ghost = dict(plan["resource_changes"][0], address="azurerm_role_assignment.ghost")
    plan["resource_changes"].append(ghost)
    (tmp_path / "plan.json").write_text(json.dumps(plan))
    inv = parse_with_plan(FIXTURE, tmp_path / "plan.json")
    assert "azurerm_role_assignment.ghost" not in {r.address for r in inv.resources}
    assert any("not in the code, ignored" in u for u in inv.unresolved)


def test_scan_with_plan(capsys: pytest.CaptureFixture[str]) -> None:
    args = ["scan", str(FIXTURE), "--skip-scanners", "--plan", str(FIXTURE / "plan.json")]
    assert main(args) == 0
    out = json.loads(capsys.readouterr().out)
    roles = {a["address"]: a["role"] for a in out["inventory"]["role_assignments"]}
    assert roles['azurerm_role_assignment.app["ops"]'] == "Owner"


def test_scan_rejects_missing_plan(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        main(["scan", str(FIXTURE), "--plan", str(tmp_path / "nope.json")])
