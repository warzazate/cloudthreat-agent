import json
from pathlib import Path
from typing import Any

import pytest

from cloudthreat.agent.loop import SYSTEM, cached, run_agent
from cloudthreat.agent.tools import Toolbox

FIXTURE = Path(__file__).parent / "fixtures" / "basic"
ALICE, SP, KV = "azuread_user.alice", "azuread_service_principal.app", "azurerm_key_vault.kv"


class ScriptedLLM:
    """Fake chat function: returns the scripted replies in order and records requests."""

    def __init__(self, replies: list[dict[str, Any]]) -> None:
        self.replies, self.requests = list(replies), []

    def __call__(self, messages, tools, fmt):  # type: ignore[no-untyped-def]
        self.requests.append(
            {"messages": json.loads(json.dumps(messages)), "tools": tools, "fmt": fmt}
        )
        return self.replies.pop(0) if self.replies else {"content": "", "tool_calls": []}


def call(name: str, **arguments: Any) -> dict[str, Any]:
    return {"content": "", "tool_calls": [{"name": name, "arguments": arguments}]}


@pytest.fixture(scope="module")
def tb() -> Toolbox:
    return Toolbox.from_dir(FIXTURE)


def test_verified_rejected_and_hypotheses_are_kept_apart(tb: Toolbox) -> None:
    final = {
        "hypotheses": [{"hops": [{"src": ALICE, "dst": KV}], "reason": "for_each hides a role"}]
    }
    llm = ScriptedLLM(
        [
            call("neighbors", node_id=ALICE),
            call("verify_path", hops=[{"src": ALICE, "dst": SP, "rule_id": "R17"}]),
            call("verify_path", hops=[{"src": ALICE, "dst": KV}]),
            {"content": "done", "tool_calls": []},
            {"content": json.dumps(final), "tool_calls": []},
        ]
    )
    r = run_agent(tb, llm, max_turns=10)
    assert r.stopped == "answer" and r.turns == 4
    assert [t.tool for t in r.journal] == ["neighbors", "verify_path", "verify_path"]
    assert len(r.verified_paths) == 1 and r.new_verified_paths == 0  # part of a rule chain
    assert r.rejected[0]["first_failure"] == 0
    (h,) = r.hypotheses
    assert h.verified is False and h.hops[0].dst == KV
    # the final request asks for structured output, without tools
    assert llm.requests[-1]["tools"] is None and "hypotheses" in json.dumps(llm.requests[-1]["fmt"])


def test_prompt_warns_about_untrusted_terraform_and_lists_rule_paths(tb: Toolbox) -> None:
    llm = ScriptedLLM([{"content": "nothing", "tool_calls": []}])
    run_agent(tb, llm)
    system, user = llm.requests[0]["messages"][:2]
    assert "untrusted_terraform" in system["content"] and system["content"] == SYSTEM
    assert "[R17]" in user["content"] and ALICE in user["content"]
    assert {t["function"]["name"] for t in llm.requests[0]["tools"]} >= {"verify_path"}


def test_max_turns_and_bad_calls(tb: Toolbox) -> None:
    llm = ScriptedLLM([call("rm_rf")] + [call("get_node", node_id="nope")] * 5)
    r = run_agent(tb, llm, max_turns=3)
    assert r.stopped == "max_turns" and r.turns == 3
    assert "unknown tool" in r.journal[0].result["error"]  # errors go back to the LLM
    assert r.hypotheses == []  # the scripted final answer is not valid JSON


def test_tool_results_are_capped_in_the_context(tb: Toolbox) -> None:
    llm = ScriptedLLM([call("get_node", node_id=KV), {"content": "", "tool_calls": []}])
    run_agent(tb, llm)
    tool_msgs = [m for m in llm.requests[1]["messages"] if m["role"] == "tool"]
    assert tool_msgs and all(len(m["content"]) <= 1500 for m in tool_msgs)


def test_backend_failure_keeps_partial_results(tb: Toolbox) -> None:
    def broken(messages, tools, fmt):  # type: ignore[no-untyped-def]
        raise ConnectionError("ollama down")

    r = run_agent(tb, broken)
    assert r.stopped == "error" and "ollama down" in (r.error or "")


def test_cache_replays_identical_requests(tmp_path: Path) -> None:
    llm = ScriptedLLM([{"content": "a", "tool_calls": []}])
    chat = cached(llm, tmp_path, "m")
    msgs = [{"role": "user", "content": "hi"}]
    assert chat(msgs, None, None) == chat(msgs, None, None) == {"content": "a", "tool_calls": []}
    assert len(llm.requests) == 1  # second call served from disk


def test_hypothesis_the_rules_prove_becomes_a_verified_path(tb: Toolbox) -> None:
    final = {"hypotheses": [{"hops": [{"src": ALICE, "dst": SP}], "reason": "no rule, I think"}]}
    llm = ScriptedLLM(
        [{"content": "", "tool_calls": []}, {"content": json.dumps(final), "tool_calls": []}]
    )
    r = run_agent(tb, llm)
    assert r.hypotheses == [] and len(r.verified_paths) == 1


def test_leads_list_identities_no_rule_reaches(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        """
data "azurerm_subscription" "sub" {}
resource "azurerm_user_assigned_identity" "vm_id" {
  name = "vm"
}
resource "azurerm_user_assigned_identity" "runbook_id" {
  name = "rb"
}
resource "azurerm_data_factory" "aa" {
  name = "aa"
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.runbook_id.id]
  }
}
resource "azurerm_role_assignment" "vm_contrib" {
  principal_id         = azurerm_user_assigned_identity.vm_id.principal_id
  role_definition_name = "Contributor"
  scope                = data.azurerm_subscription.sub.id
}
"""
    )
    tb = Toolbox.from_dir(tmp_path)
    llm = ScriptedLLM([{"content": "", "tool_calls": []}])
    run_agent(tb, llm)
    user = llm.requests[0]["messages"][1]["content"]
    lead = next(line for line in user.splitlines() if "azurerm_data_factory.aa" in line)
    assert "runs as azurerm_user_assigned_identity.runbook_id" in lead
    assert "azurerm_user_assigned_identity.vm_id (Contributor: *)" in lead  # role actions shown


def test_empty_object_is_invalid_and_asked_again(tb: Toolbox) -> None:
    ok = {"hypotheses": [{"hops": [{"src": ALICE, "dst": KV}], "reason": "r"}]}
    llm = ScriptedLLM(
        [
            {"content": "", "tool_calls": []},
            {"content": "{}", "tool_calls": []},
            {"content": json.dumps(ok), "tool_calls": []},
        ]
    )
    r = run_agent(tb, llm)
    assert r.final == "ok" and len(r.hypotheses) == 1
    assert "not valid JSON" in llm.requests[-1]["messages"][-1]["content"]


def test_final_status_empty_and_invalid(tb: Toolbox) -> None:
    empty = run_agent(
        tb,
        ScriptedLLM(
            [{"content": "", "tool_calls": []}, {"content": '{"hypotheses": []}', "tool_calls": []}]
        ),
    )
    assert empty.final == "empty"
    bad = run_agent(
        tb,
        ScriptedLLM(
            [{"content": "", "tool_calls": []}] + [{"content": "{}", "tool_calls": []}] * 2
        ),
    )
    assert bad.final == "invalid" and bad.hypotheses == []


def test_tool_call_written_as_text_is_nudged_once(tb: Toolbox) -> None:
    text_call = {"content": 'verify_path(hops=[{"src": "a"}])', "tool_calls": []}
    llm = ScriptedLLM([text_call, text_call])
    r = run_agent(tb, llm)
    nudges = [
        m
        for m in llm.requests[1]["messages"]
        if m["role"] == "user" and "call the tool" in m["content"]
    ]
    assert len(nudges) == 1 and r.stopped == "answer"


def test_ollama_chat_sends_think_false_and_temperature_0(monkeypatch: pytest.MonkeyPatch) -> None:
    import types

    import ollama

    from cloudthreat.agent.loop import ollama_chat

    seen: dict[str, Any] = {}

    class FakeClient:
        def __init__(self, timeout: float) -> None:
            pass

        def chat(self, **kwargs: Any) -> Any:
            seen.update(kwargs)
            msg = types.SimpleNamespace(content="hi", tool_calls=None)
            return types.SimpleNamespace(message=msg)

    monkeypatch.setattr(ollama, "Client", FakeClient)
    assert ollama_chat("m")([], None, None) == {"content": "hi", "tool_calls": []}
    assert seen["think"] is False and seen["options"] == {"temperature": 0}
    ollama_chat("m", options={"temperature": 0.7})([], None, None)
    assert seen["options"] == {"temperature": 0.7}


def test_invented_citation_drops_the_hypothesis(tb: Toolbox) -> None:
    docs = {"microsoft.app/containerApps/exec/action": "Connect to console of a container app"}
    tbd = Toolbox(tb.root, tb.inv, tb.g, [], docs)
    hop = [{"src": ALICE, "dst": KV}]
    real = "microsoft.app/containerApps/exec/action: Connect to console of a container app"
    final = {
        "hypotheses": [
            {"hops": hop, "reason": "cited", "citation": real},
            {"hops": hop, "reason": "made up", "citation": "Microsoft.X/run/action: runs code"},
            {"hops": hop, "reason": "terraform gap"},
        ]
    }
    llm = ScriptedLLM([{"content": "", "tool_calls": []}, {"content": json.dumps(final)}])
    r = run_agent(tbd, llm)
    assert [(h.reason, h.citation_verified) for h in r.hypotheses] == [
        ("cited", True),
        ("terraform gap", False),
    ]
    assert r.rejected[-1]["reason"] == "citation not in the documentation"
    assert "search_docs" in json.dumps(llm.requests[0]["tools"])


def test_path_through_a_resource_becomes_a_hop_to_its_identity(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        """
resource "azuread_user" "dev" {
  user_principal_name = "dev@example.com"
}
resource "azurerm_user_assigned_identity" "api" {
  name                = "id-api"
  resource_group_name = "rg"
  location            = "westeurope"
}
resource "azurerm_container_app" "api" {
  name                = "ca"
  resource_group_name = "rg"
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.api.id]
  }
}
"""
    )
    tbx = Toolbox.from_dir(tmp_path)
    dev, app, mi = (
        "azuread_user.dev",
        "azurerm_container_app.api",
        "azurerm_user_assigned_identity.api",
    )
    via = [{"src": dev, "dst": app}, {"src": app, "dst": mi}]
    stop = [{"src": dev, "dst": app}]
    final = {"hypotheses": [{"hops": via, "reason": "exec"}, {"hops": stop, "reason": "exec"}]}
    llm = ScriptedLLM([{"content": "", "tool_calls": []}, {"content": json.dumps(final)}])
    r = run_agent(tbx, llm)
    assert [[(x.src, x.dst) for x in h.hops] for h in r.hypotheses] == [[(dev, mi)], [(dev, mi)]]


ACA = """
resource "azuread_user" "dev" {
  user_principal_name = "dev@example.com"
}
resource "azurerm_user_assigned_identity" "api" {
  name                = "id-api"
  resource_group_name = "rg"
  location            = "westeurope"
}
resource "azurerm_container_app" "api" {
  name                = "ca"
  resource_group_name = "rg"
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.api.id]
  }
}
resource "azurerm_role_assignment" "dev" {
  scope                = azurerm_container_app.api.id
  role_definition_name = "ROLE"
  principal_id         = azuread_user.dev.object_id
}
"""
EXEC = "microsoft.app/containerApps/exec/action"
ACA_DOCS = {EXEC: "Connect to console of a container app", "Microsoft.Cache/redis/write": "x"}


def _aca(tmp_path: Path, role: str, picks: list[str]) -> Any:
    (tmp_path / "main.tf").write_text(ACA.replace("ROLE", role))
    plain = Toolbox.from_dir(tmp_path)
    tbx = Toolbox(plain.root, plain.inv, plain.g, [], ACA_DOCS)
    hop = [{"src": "azuread_user.dev", "dst": "azurerm_user_assigned_identity.api"}]
    final = {"hypotheses": [{"hops": hop, "reason": "console"}]}
    llm = ScriptedLLM(
        [{"content": "", "tool_calls": []}, {"content": json.dumps(final)}]
        + [{"content": json.dumps({"operation": p})} for p in picks]
    )
    return run_agent(tbx, llm), llm


def test_doc_oracle_keeps_a_granted_operation_the_model_picks(tmp_path: Path) -> None:
    from cloudthreat.agent.candidates import type_ops as _type_ops

    r, llm = _aca(tmp_path, "Contributor", [EXEC])
    (h,) = r.hypotheses
    assert h.citation_verified and h.citation.startswith(EXEC)
    assert llm.requests[-1]["fmt"]["properties"]["operation"]["enum"] == [EXEC, "none"]
    plain = Toolbox.from_dir(tmp_path)
    tb_ops = Toolbox(plain.root, plain.inv, plain.g, [], ACA_DOCS)
    assert _type_ops(tb_ops, "azurerm_container_app") == [EXEC]  # not the redis operation


def test_doc_oracle_rejects_ungranted_or_unpicked(tmp_path: Path) -> None:
    reader, llm = _aca(tmp_path, "Reader", [])
    assert reader.hypotheses == [] and "grant no documented" in reader.rejected[-1]["reason"]
    assert all(req["fmt"] is None or "hypotheses" in json.dumps(req["fmt"]) for req in llm.requests)
    none, _ = _aca(tmp_path, "Contributor", ["none"])
    assert none.hypotheses == [] and "no granted operation" in none.rejected[-1]["reason"]


def test_named_op_reads_only_the_answer_line() -> None:
    from cloudthreat.agent.loop import named_op

    ops = ["Microsoft.App/containerApps/write", "Microsoft.App/containerApps/exec/action"]
    ruled_out = "Microsoft.App/containerApps/write does not run code.\n"
    assert named_op(ruled_out + "ANSWER: Microsoft.App/containerApps/exec/action", ops) == ops[1]
    assert named_op(ruled_out + "ANSWER: none", ops) is None
    assert named_op(ruled_out, ops) is None  # no answer line: nothing picked
    assert named_op("ANSWER: `microsoft.app/containerapps/write`", ops) == ops[0]
    assert named_op("ANSWER: Microsoft.App/containerApps/write/extra", ops) is None
    assert named_op("**ANSWER:** `Microsoft.App/containerApps/write`", ops) == ops[0]  # markdown
