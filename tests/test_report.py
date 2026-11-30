import json
import re
from pathlib import Path

import pytest

from cloudthreat import cli
from cloudthreat.report.markdown import to_markdown
from cloudthreat.report.sarif import to_sarif

ROOT = Path(__file__).parents[1]
CASE = ROOT / "benchmarks" / "gaps" / "logic_app"


@pytest.fixture
def scan(capsys: pytest.CaptureFixture[str]) -> dict:
    assert cli.main(["scan", str(CASE), "--skip-scanners"]) == 0
    return json.loads(capsys.readouterr().out)


def test_sarif_has_one_located_result_per_chain(
    scan: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(ROOT)
    sarif = to_sarif(scan, CASE)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["rules"][0]["properties"]["security-severity"] == "8.0"
    assert len(run["results"]) == len(scan["attack_paths"]) == 1
    result = run["results"][0]
    assert result["properties"]["rules"] == ["R24", "R10"]
    loc = result["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "benchmarks/gaps/logic_app/main.tf"
    line = (CASE / "main.tf").read_text().splitlines()[loc["region"]["startLine"] - 1]
    assert line.startswith('resource "azurerm_role_assignment"')  # the block to remove


def test_markdown_lists_chain_rules_and_fix(scan: dict) -> None:
    md = to_markdown(scan)
    assert "Verified attack paths: **1**" in md
    assert "| 1 | R24 " in md and "| 2 | R10 " in md
    assert "```diff" in md


def test_markdown_neutralises_untrusted_text(scan: dict) -> None:
    scan["agent"] = {
        "model": "m",
        "turns": 1,
        "seconds": 1.0,
        "stopped": "answer",
        "final": "ok",
        "verified_paths": [],
        "new_verified_paths": 0,
        "rejected": [],
        "hypotheses": [
            {
                "hops": [{"src": "a`b", "dst": "c"}],
                "reason": "<img src=x onerror=alert(1)> [click](https://evil.example)",
                "verified": False,
            }
        ],
        "journal": [],
    }
    md = to_markdown(scan)
    assert "NOT verified" in md
    assert not re.search(r"(?<!\\)<img", md)  # only as escaped text: \<img
    assert not re.search(r"(?<!\\)\]\(", md)  # no live link, only \]\(
    assert "`a'b`" in md  # a backtick in an address cannot close the code span


def test_report_cli(scan: dict, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "scan.json"
    f.write_text(json.dumps(scan))
    assert cli.main(["report", str(f), "--format", "sarif", "--source", str(CASE)]) == 0
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"
    with pytest.raises(SystemExit):
        cli.main(["report", str(f), "--format", "sarif"])  # --source is required for sarif
