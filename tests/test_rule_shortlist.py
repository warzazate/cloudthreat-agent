import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "rule_shortlist", Path(__file__).parents[1] / "scripts" / "rule_shortlist.py"
)
assert spec and spec.loader
rs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rs)


def test_hits_flag_execution_operations_only() -> None:
    ops = [
        "Microsoft.Compute/virtualMachineScaleSets/runCommand/action",
        "Microsoft.Compute/virtualMachineScaleSets/extensions/write",
        "microsoft.app/containerApps/exec/action",
        "Microsoft.Compute/virtualMachineScaleSets/read",
        "Microsoft.Compute/virtualMachineScaleSets/powerOff/action",
    ]
    h = rs.hits(ops)
    assert set(h) == {"run_command", "extension", "exec"}
    assert all("read" not in o and "powerOff" not in o for v in h.values() for o in v)


def test_shortlist_skips_covered_and_identityless(tmp_path: Path) -> None:
    docs = tmp_path / "r"
    docs.mkdir()
    ident = "* `identity` - (Optional) An `identity` block.\n"
    arm = "/subscriptions/x/providers/Microsoft.Compute/virtualMachineScaleSets/s\n"
    (docs / "linux_virtual_machine_scale_set.html.markdown").write_text(ident + arm)
    (docs / "linux_virtual_machine.html.markdown").write_text(ident + arm)  # covered by R18
    (docs / "resource_group.html.markdown").write_text(arm)  # no identity
    ops = {"Microsoft.Compute/virtualMachineScaleSets/runCommand/action"}
    rows = rs.shortlist(docs, ops)
    assert [r["type"] for r in rows] == ["azurerm_linux_virtual_machine_scale_set"]
    assert rows[0]["hits"] == {"run_command": sorted(ops)}


def test_operations_parse_table_rows(tmp_path: Path) -> None:
    (tmp_path / "p.md").write_text(
        "> | `Microsoft.Logic/workflows/write` | Creates. |\n"
        "| microsoft.app/jobs/start/action | x |\n"
    )
    assert rs.operations(tmp_path) == {
        "Microsoft.Logic/workflows/write",
        "microsoft.app/jobs/start/action",
    }
