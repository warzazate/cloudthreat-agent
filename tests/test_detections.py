import pytest
import yaml

from cloudthreat import cli
from cloudthreat.detections.catalog import SPECS
from cloudthreat.detections.sigma import hypothesis_rule, template, verify
from cloudthreat.graph.build import CAPABILITIES
from cloudthreat.rules import RULES


def test_every_rule_has_a_sourced_log_spec() -> None:
    assert set(SPECS) == {r.id for r in RULES}
    assert all(s.operations and s.sources for s in SPECS.values())


def test_r21_activity_operations_are_capability_actions() -> None:
    storage = {a for edge, kind, acts in CAPABILITIES if kind == "storage" for a in acts}
    assert set(SPECS["R21"].operations) <= storage


@pytest.mark.parametrize("rule_id", sorted(SPECS))
def test_template_passes_the_verifier_and_converts(rule_id: str) -> None:
    v = verify(template(rule_id), rule_id)
    assert v.ok, v.errors
    assert v.kql and v.kql.startswith(v.table or "?")


def test_r10_kql() -> None:
    kql = verify(template("R10"), "R10").kql
    assert kql == (
        "AzureActivity\n| where "
        'OperationNameValue =~ "Microsoft.Authorization/roleAssignments/write"'
        ' and ActivityStatusValue =~ "Succeeded"'
    )


def test_entra_rules_need_success() -> None:
    kql = verify(template("R17"), "R17").kql or ""
    assert kql.endswith(' and Result =~ "success"')


def _edit(rule_id: str, **changes: object) -> str:
    doc = yaml.safe_load(template(rule_id))
    for key, value in changes.items():
        if key == "selection":
            doc["detection"]["selection"] = value
        else:
            doc[key] = value
    return yaml.safe_dump(doc)


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"selection": {"OperationNameValue": "Microsoft.Fake/things/write"}}, "unknown operation"),
        (
            {"selection": {"OperationNameValue": "Microsoft.Compute/virtualMachines/start/action"}},
            "no OperationNameValue condition on an operation of R10",
        ),
        ({"selection": {"Operation": "x"}}, "is not a column of AzureActivity"),
        ({"tags": ["attack.t1078"]}, "tags must include"),
        ({"logsource": {"product": "azure", "service": "signinlogs"}}, "logsource must be"),
    ],
)
def test_verifier_rejects_bad_drafts(changes: dict[str, object], error: str) -> None:
    v = verify(_edit("R10", **changes), "R10")
    assert not v.ok and any(error in e for e in v.errors), v.errors


def test_verifier_rejects_garbage_and_oversize() -> None:
    assert not verify("title: [unclosed", "R10").ok
    assert not verify("not: a sigma rule\n", "R10").ok
    assert "longer than" in verify("x" * 30_000, "R10").errors[0]


def test_sigma_cli(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["sigma", "--rule", "R24", "--kql"]) == 0
    out = capsys.readouterr().out
    assert "Microsoft.Logic/workflows/write" in out and "AzureActivity" in out


def test_not_condition_converts() -> None:
    doc = yaml.safe_load(template("R24"))
    doc["detection"]["filter"] = {"Caller|endswith": "@ops.example"}
    doc["detection"]["condition"] = "selection and not filter"
    v = verify(yaml.safe_dump(doc), "R24")
    assert v.ok, v.errors
    assert v.kql and 'not(Caller endswith "@ops.example")' in v.kql


def test_draft_yaml_skips_the_reasoning() -> None:
    from cloudthreat.detections.draft import _yaml

    content = "<think>```yaml\ntitle: draft\n```</think>\n```yaml\ntitle: final\n```"
    assert _yaml(content) == "title: final\n"


def test_hypothesis_rule_watches_the_judged_operation() -> None:
    op = "Microsoft.Batch/batchAccounts/pools/write"
    text, kql = hypothesis_rule("azurerm_user_assigned_identity.dev", "id.pool", op)
    doc = yaml.safe_load(text)
    assert doc["detection"]["selection"]["OperationNameValue"] == [op]
    assert "UNVERIFIED" in doc["description"]
    assert kql.startswith("AzureActivity") and op in kql and "Succeeded" in kql
