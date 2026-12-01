import json
from pathlib import Path
from typing import Any

import pytest

from cloudthreat.gaps import load, measure

ROOT = Path(__file__).parents[1]
CASES = load(ROOT / "ground_truth" / "gaps.yaml")


@pytest.mark.parametrize("name", sorted(CASES))
def test_rules_alone_miss_every_open_gap_and_fall_in_no_trap(name: str) -> None:
    r = measure(ROOT / "benchmarks" / "gaps" / name, CASES[name])
    # a case the rules solve is no longer a gap: mark it closed_by in gaps.yaml
    closed = bool(CASES[name].get("closed_by"))
    assert r.rules_found == (len(CASES[name]["expected"]) if closed else 0)
    assert r.rules_false_hops == 0


def test_disabled_rule_is_restored() -> None:
    from cloudthreat import rules

    before = len(rules.RULES)
    measure(ROOT / "benchmarks" / "gaps" / "runbook_without_r23", CASES["runbook_without_r23"])
    assert len(rules.RULES) == before


def test_agent_scoring() -> None:
    vm, runbook = (
        "azurerm_linux_virtual_machine.vm.identity",
        "azurerm_user_assigned_identity.runbook",
    )
    final = {
        "hypotheses": [
            {"hops": [{"src": vm, "dst": runbook}], "reason": "runbook write"},
            {"hops": [{"src": vm, "dst": "data.azurerm_subscription.current"}], "reason": "?"},
        ]
    }
    replies = iter(
        [{"content": "", "tool_calls": []}, {"content": json.dumps(final), "tool_calls": []}]
    )

    def chat(messages: Any, tools: Any, fmt: Any) -> dict[str, Any]:
        return next(replies)

    case = CASES["runbook_without_r23"]  # still a gap: R23 is disabled for it
    r = measure(ROOT / "benchmarks" / "gaps" / "runbook_without_r23", case, chat, "fake")
    assert (r.agent_right, r.agent_wrong, r.agent_false_hops) == (1, 1, 0)


def test_path_from_a_trapped_identity_is_a_false_positive() -> None:
    reader = "azurerm_user_assigned_identity.reader"
    final = {
        "hypotheses": [
            {"hops": [{"src": reader, "dst": "azurerm_automation_account.aa"}], "reason": "lead"}
        ]
    }
    replies = iter(
        [{"content": "", "tool_calls": []}, {"content": json.dumps(final), "tool_calls": []}]
    )

    def chat(messages: Any, tools: Any, fmt: Any) -> dict[str, Any]:
        return next(replies)

    r = measure(ROOT / "benchmarks" / "gaps" / "trap_reader", CASES["trap_reader"], chat, "fake")
    assert (r.agent_wrong, r.agent_false_hops) == (1, 1)


def test_vote_keeps_hypotheses_most_runs_agree_on() -> None:
    dev, api = "azuread_user.dev", "azurerm_user_assigned_identity.api"
    right = {"hops": [{"src": dev, "dst": api}], "reason": "console"}
    once = {"hops": [{"src": dev, "dst": "data.azurerm_subscription.current"}], "reason": "?"}
    finals = [[right, once], [right], [right, right]]  # a repeat inside one run counts once
    replies = iter(
        r for f in finals for r in ({"content": ""}, {"content": json.dumps({"hypotheses": f})})
    )

    def chat(messages: Any, tools: Any, fmt: Any) -> dict[str, Any]:
        return {"tool_calls": [], **next(replies)}

    case = CASES["container_app"]
    r = measure(ROOT / "benchmarks" / "gaps" / "container_app", case, chat, "fake", None, 3, 2)
    assert (r.agent_right, r.agent_wrong) == (1, 0)


def test_regex_reference_on_granted_operations() -> None:
    from cloudthreat.agent.candidates import regex_judge

    docs = {
        "microsoft.app/containerApps/exec/action": "Connect to console of a container app",
        "Microsoft.ServiceBus/namespaces/authorizationRules/listkeys/action": "List keys",
        "Microsoft.Batch/batchAccounts/pools/write": "Creates a new pool on a Batch account",
    }
    assert regex_judge(list(docs)) == ["microsoft.app/containerApps/exec/action"]
    app = measure(ROOT / "benchmarks" / "gaps" / "container_app", CASES["container_app"], docs=docs)
    assert (app.ref_right, app.ref_wrong, app.ref_false) == (1, 0, 0)
    bus = "trap_servicebus_keys"
    sb = measure(ROOT / "benchmarks" / "gaps" / bus, CASES[bus], docs=docs)
    assert (sb.ref_right, sb.ref_false) == (0, 0)  # listkeys granted, not judged a takeover
    pool = measure(ROOT / "benchmarks" / "gaps" / "batch_pool", CASES["batch_pool"], docs=docs)
    assert pool.ref_right == 0  # pools/write is granted but its name does not look like code


def test_llm_judge_votes_on_enumerated_candidates() -> None:
    pool = "Microsoft.Batch/batchAccounts/pools/write"
    docs = {pool: "Creates a new pool on a Batch account or updates an existing pool"}
    answers = iter([pool, "none", pool, "none", "none", "none"])

    def chat(messages: Any, tools: Any, fmt: Any) -> dict[str, Any]:
        assert fmt["properties"]["operation"]["enum"] == [pool, "none"]
        return {"content": json.dumps({"operation": next(answers)}), "tool_calls": []}

    case = CASES["batch_pool"]
    found = measure(ROOT / "benchmarks" / "gaps" / "batch_pool", case, chat, "f", docs, 3, 2, True)
    assert (found.judge_right, found.judge_false) == (1, 0)
    lost = measure(ROOT / "benchmarks" / "gaps" / "batch_pool", case, chat, "f", docs, 3, 2, True)
    assert lost.judge_right == 0  # only one of three answers named an operation


def test_judge_examples_come_from_covered_resources_only() -> None:
    from cloudthreat.agent.loop import EXAMPLES

    seen: list[str] = []
    pool = "Microsoft.Batch/batchAccounts/pools/write"

    def chat(messages: Any, tools: Any, fmt: Any) -> dict[str, Any]:
        seen.append(messages[0]["content"])
        return {"content": json.dumps({"operation": "none"}), "tool_calls": []}

    docs = {pool: "Creates a new pool on a Batch account or updates an existing pool"}
    case = CASES["batch_pool"]
    measure(ROOT / "benchmarks" / "gaps" / "batch_pool", case, chat, "f", docs, 1, 1, True, True)
    assert seen and seen[0].startswith(EXAMPLES)
    benchmark_types = {"container", "batch", "factory", "automation", "servicebus", "eventhub"}
    assert not any(t in EXAMPLES.lower() for t in benchmark_types)  # no test-case leakage
