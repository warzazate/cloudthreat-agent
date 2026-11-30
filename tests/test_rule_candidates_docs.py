import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "rule_candidates_docs", Path(__file__).parents[1] / "scripts" / "rule_candidates_docs.py"
)
assert spec and spec.loader
rc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rc)


def test_descriptions_keep_write_and_action_rows(tmp_path: Path) -> None:
    (tmp_path / "containers.md").write_text(
        "> | Action | Description |\n"
        "> | --- | --- |\n"
        "> | `Microsoft.ContainerInstance/containerGroups/containers/exec/action` | Exec into a"
        " specific container. |\n"
        "> | Microsoft.ContainerInstance/containerGroups/read | Get all container groups. |\n"
    )
    d = rc.descriptions(tmp_path)
    assert d == {
        "Microsoft.ContainerInstance/containerGroups/containers/exec/action": "Exec into a"
        " specific container."
    }
    assert rc.own("Microsoft.ContainerInstance/containerGroups", d) == d
    assert rc.own("Microsoft.ContainerInstance/containerGroupProfiles", d) == {}


def test_verified_keeps_only_listed_operations_of_a_takeover() -> None:
    ops = {"Microsoft.App/containerApps/exec/action": "Exec into a container app"}
    answer = {
        "takeover": True,
        "actions": ["microsoft.app/containerapps/exec/action", "Microsoft.App/invented/action"],
    }
    assert rc.verified(answer, ops) == ["Microsoft.App/containerApps/exec/action"]
    assert rc.verified({**answer, "takeover": False}, ops) == []
    assert rc.verified({**answer, "takeover": "true"}, ops) == []  # schema not trusted


def test_type_sets_are_disjoint_and_complete() -> None:
    assert len(rc.POSITIVES) == 8 and len(rc.CONTROLS) == 12
    assert not rc.POSITIVES.keys() & rc.CONTROLS.keys()
