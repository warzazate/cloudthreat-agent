import csv
import importlib.util
import io
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("adx_s10", ROOT / "scripts" / "adx_s10.py")
assert spec and spec.loader
adx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adx)


def test_every_rule_has_positives_and_negatives_differ_from_them() -> None:
    evs, positives, negatives = adx.events()
    assert len(positives) == 20
    by_marker = {e["CorrelationId"]: e for e in evs}
    for neg in negatives:
        e = by_marker[neg]
        rid = neg.split("-")[0]
        spec = adx.SPECS[rid]
        op = e[adx.OPERATION_FIELD[spec.table]]
        failed = e.get("ActivityStatusValue") in ("Failed", "Started") or e.get("Result") in (
            "failure",
            "timeout",
        )
        # a negative is never a successful use of one of the rule's operations
        assert op not in spec.operations or failed
    # every Entra rule is tested against a failed attempt
    assert {n.split("-")[0] for n in negatives if n.endswith("-failure")} == {
        r for r, s in adx.SPECS.items() if s.table == "AuditLogs"
    }


def test_setup_rows_follow_the_sentinel_schema(tmp_path: Path) -> None:
    for table in adx.TABLES.values():
        cols = {"CorrelationId": "string", "TimeGenerated": "datetime", "Extra": "dynamic"}
        cols |= {
            c: "string"
            for c in (
                "OperationNameValue",
                "ActivityStatusValue",
                "OperationName",
                "ResourceProvider",
                "Result",
            )
        }
        (tmp_path / f"{table}-metadata.json").write_text(json.dumps({"columns": cols}))
        (tmp_path / f"{table}-base-event.json").write_text(json.dumps({"Extra": {}}))
    evs, _, _ = adx.events()
    text = adx.setup(tmp_path, evs)
    assert text.count(".create-merge table") == 3
    block = text.split(".ingest inline into table AzureActivity <|\n")[1].split("\n\n")[0]
    rows = list(csv.reader(io.StringIO(block)))
    assert rows and all(len(r) == 8 for r in rows)
    assert rows[0][2] == "{}"  # dynamic column as JSON


def test_check_query_covers_every_rule() -> None:
    _, positives, negatives = adx.events()
    q = adx.check(positives, negatives)
    for rid in adx.SPECS:
        assert f'Rule = "{rid}"' in q
    assert "set_intersect(Hits, negatives)" in q


def test_accepted_drafts_are_rechecked_and_added() -> None:
    _, positives, negatives = adx.events()
    good = {"rule": "R10", "mode": "guided", "ok": True, "kql": "x", "text": adx.template("R10")}
    forged = {"rule": "R11", "mode": "blind", "ok": True, "kql": "AuditLogs", "text": "not sigma"}
    q = adx.check(positives, negatives, [good, forged])
    assert 'Rule = "R10-guided"' in q
    assert "R11-blind" not in q  # its text fails the verifier: the kql field is not trusted
