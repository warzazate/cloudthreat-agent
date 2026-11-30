"""Run Checkov and Trivy on a Terraform directory and normalise their results into Findings.

A missing or failing scanner never stops the scan: it yields a warning instead."""

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from cloudthreat.models import Finding, Severity

TIMEOUT_S = 600


def parse_checkov(report: Any) -> list[Finding]:
    # one dict per framework; a list when several frameworks ran
    reports = report if isinstance(report, list) else [report]
    return [
        Finding(
            scanner="checkov",
            rule_id=c["check_id"],
            severity=Severity.from_scanner(c.get("severity")),
            node_id=c["resource"],
            message=c["check_name"],
            url=c.get("guideline"),
        )
        for r in reports
        for c in r.get("results", {}).get("failed_checks", [])
    ]


def parse_trivy(report: Any) -> list[Finding]:
    return [
        Finding(
            scanner="trivy",
            rule_id=m["ID"],
            severity=Severity.from_scanner(m.get("Severity")),
            node_id=m.get("CauseMetadata", {}).get("Resource") or "",
            message=m.get("Title", ""),
            url=m.get("PrimaryURL"),
        )
        for r in report.get("Results") or []
        for m in r.get("Misconfigurations") or []
        if m.get("Status") == "FAIL"
    ]


SCANNERS = {
    "checkov": (
        ["-d", "{path}", "--framework", "terraform", "--quiet", "--compact", "-o", "json"],
        parse_checkov,
    ),
    "trivy": (["config", "--quiet", "--format", "json", "{path}"], parse_trivy),
}


def run_scanners(path: Path) -> tuple[list[Finding], list[str]]:
    """(findings, warnings). Checkov exits 1 when it finds problems: the JSON is what counts."""
    findings: list[Finding] = []
    warnings: list[str] = []
    for name, (args, parse) in SCANNERS.items():
        exe = shutil.which(name)
        if exe is None:
            warnings.append(f"{name}: not installed, skipped")
            continue
        cmd = [exe, *(a.replace("{path}", str(path)) for a in args)]
        try:
            out = subprocess.run(  # noqa: S603  (fixed binary and arguments, no shell)
                cmd, capture_output=True, text=True, timeout=TIMEOUT_S, check=False
            ).stdout
            findings += parse(json.loads(out))
        except (subprocess.TimeoutExpired, json.JSONDecodeError, KeyError, TypeError) as e:
            warnings.append(f"{name}: failed ({type(e).__name__}), skipped")
    return findings, warnings
