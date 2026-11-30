import shutil
import subprocess
from pathlib import Path
from typing import Any

import networkx as nx
import pytest

from cloudthreat import scanners
from cloudthreat.graph.build import attach_findings, build_graph
from cloudthreat.models import Finding, Severity
from cloudthreat.parsers.terraform_hcl import parse_dir
from cloudthreat.scanners import parse_checkov, parse_trivy, run_scanners

FIXTURE = Path(__file__).parent / "fixtures" / "basic"

# trimmed copies of real report entries (TerraGoat, 2026-11-30)
CHECKOV = {
    "results": {
        "failed_checks": [
            {
                "check_id": "CKV_AZURE_39",
                "check_name": "Ensure that no custom subscription owner roles are created",
                "resource": "azurerm_role_definition.reader",
                "severity": None,
                "guideline": "https://docs.prismacloud.io/x",
            }
        ]
    }
}
TRIVY = {
    "Results": [
        {
            "Target": "main.tf",
            "Misconfigurations": [
                {
                    "ID": "AZU-0012",
                    "Title": "Storage account network rules default action should be deny",
                    "Severity": "CRITICAL",
                    "Status": "FAIL",
                    "PrimaryURL": "https://avd.aquasec.com/misconfig/azu-0012",
                    "CauseMetadata": {"Resource": "azurerm_storage_account.sa"},
                },
                {"ID": "AZU-0001", "Status": "PASS", "CauseMetadata": {"Resource": "x.y"}},
            ],
        },
        {"Target": "other.tf"},  # no misconfiguration block
    ]
}


def test_parse_checkov_without_severity_is_unknown() -> None:
    (f,) = parse_checkov(CHECKOV)
    assert (f.scanner, f.rule_id, f.node_id) == (
        "checkov",
        "CKV_AZURE_39",
        "azurerm_role_definition.reader",
    )
    assert f.severity is Severity.UNKNOWN
    assert parse_checkov([CHECKOV, {"results": {}}]) == [f]  # several frameworks


def test_parse_trivy_keeps_failures_only() -> None:
    (f,) = parse_trivy(TRIVY)
    assert (f.rule_id, f.node_id, f.severity) == (
        "AZU-0012",
        "azurerm_storage_account.sa",
        Severity.CRITICAL,
    )


def test_attach_findings_to_graph_nodes() -> None:
    g = build_graph(parse_dir(FIXTURE))
    stray = Finding(
        scanner="trivy", rule_id="AZU-9", severity=Severity.LOW, node_id="module.x.y.z", message="m"
    )
    unattached = attach_findings(g, [*parse_checkov(CHECKOV), *parse_trivy(TRIVY), stray])
    assert g.nodes["azurerm_role_definition.reader"]["findings"] == ["CKV_AZURE_39"]
    assert g.nodes["azurerm_storage_account.sa"]["findings"] == ["AZU-0012"]
    assert unattached == [stray]


def test_missing_scanner_is_a_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None)
    findings, warnings = run_scanners(FIXTURE)
    assert findings == []
    assert warnings == ["checkov: not installed, skipped", "trivy: not installed, skipped"]


def test_broken_scanner_output_is_a_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")

    def fake_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 1, stdout="not json")

    monkeypatch.setattr(scanners.subprocess, "run", fake_run)
    findings, warnings = run_scanners(FIXTURE)
    assert findings == []
    assert warnings == [
        "checkov: failed (JSONDecodeError), skipped",
        "trivy: failed (JSONDecodeError), skipped",
    ]


@pytest.mark.skipif(
    not (shutil.which("checkov") and shutil.which("trivy")), reason="scanners not installed"
)
def test_real_scanners_on_fixture() -> None:
    findings, warnings = run_scanners(FIXTURE)
    assert warnings == []
    g = build_graph(parse_dir(FIXTURE))
    attach_findings(g, findings)
    assert {f.scanner for f in findings} == {"checkov", "trivy"}
    assert any("findings" in d for _, d in g.nodes(data=True))
    assert isinstance(g, nx.MultiDiGraph)
