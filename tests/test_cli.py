import json
from pathlib import Path

import pytest

from cloudthreat import __version__
from cloudthreat.cli import main

FIXTURE = Path(__file__).parent / "fixtures" / "basic"


def test_main_without_command_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "scan" in capsys.readouterr().out


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_scan_prints_inventory_graph_and_findings(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(FIXTURE), "--skip-scanners"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert {"resources", "identities", "role_assignments", "unresolved"} <= out["inventory"].keys()
    assert {"nodes", "edges"} <= out["graph"].keys()
    assert out["findings"] == [] and out["warnings"] == []
    chains = {tuple(link["rule_id"] for link in c["links"]) for c in out["attack_paths"]}
    assert ("R17", "R14") in chains  # alice -> owned app's SP -> Global Administrator
    assert {p["rule_id"] for p in out["escalation_links"]} >= {"R14", "R17", "R18"}


def test_scan_rejects_missing_directory(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["scan", str(tmp_path / "nope")])
    assert exc.value.code == 2


def test_scan_with_agent_uses_the_llm(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import cloudthreat.cli as cli

    replies = iter(
        [{"content": "", "tool_calls": []}, {"content": '{"hypotheses": []}', "tool_calls": []}]
    )
    monkeypatch.setattr(cli, "ollama_chat", lambda model: lambda m, t, f: next(replies))
    args = ["scan", str(FIXTURE), "--skip-scanners", "--agent", "--cache-dir", str(tmp_path)]
    assert main(args) == 0
    agent = json.loads(capsys.readouterr().out)["agent"]
    assert agent["stopped"] == "answer" and agent["model"] == "cloudthreat-llm"


def test_scan_judge_needs_perms_docs() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["scan", str(FIXTURE), "--skip-scanners", "--judge"])
    assert exc.value.code == 2


def test_scan_judge_adds_a_sigma_rule_per_hit(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import cloudthreat.cli as cli

    op, exec_ = (
        "Microsoft.Batch/batchAccounts/pools/write",
        "microsoft.app/containerApps/exec/action",
    )
    (tmp_path / "compute.md").write_text(
        f"> | **DataAction** | **Description** |\n> | `{exec_}` | Connect to console |\n"
    )
    monkeypatch.setattr(cli, "ollama_chat", lambda *a, **k: None)
    found = [("dev", "pool_id", op), ("dev", "app_id", exec_)]
    monkeypatch.setattr(cli, "judge_candidates", lambda *a, **k: found)
    args = ["scan", str(FIXTURE), "--skip-scanners", "--judge", "--perms-docs", str(tmp_path)]
    assert main(args) == 0
    pool, app = json.loads(capsys.readouterr().out)["judge"]["hits"]
    assert op in pool["sigma"] and op in pool["kql"]
    assert app["sigma"] is None and "DataAction" in app["note"]
