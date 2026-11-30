from typing import Any

import yaml

from cloudthreat.detections.draft import compare, draft
from cloudthreat.detections.sigma import template


def _scripted(*contents: str) -> Any:
    replies = iter(contents)
    seen: list[list[dict[str, Any]]] = []

    def chat(messages: list[dict[str, Any]], tools: Any, fmt: Any) -> dict[str, Any]:
        seen.append(list(messages))
        return {"content": next(replies), "tool_calls": []}

    chat.seen = seen  # type: ignore[attr-defined]
    return chat


def test_bad_draft_is_repaired_once_with_the_verifier_errors() -> None:
    good = yaml.safe_load(template("R24"))
    good["detection"]["filter"] = {"Caller|endswith": "@ops.example"}
    good["detection"]["condition"] = "selection and not filter"
    bad = dict(good, tags=["attack.t1078"])
    chat = _scripted(f"```yaml\n{yaml.safe_dump(bad)}```", f"```yaml\n{yaml.safe_dump(good)}```")
    d = draft("R24", chat, guided=True)
    assert d.attempts == 2 and d.verdict and d.verdict.ok
    assert any("tags must include" in e for e in d.first_errors)
    assert "tags must include" in chat.seen[1][-1]["content"]  # errors sent back
    c = compare(d)
    assert c["fields_added"] == ["Caller"] and c["operations_missed"] == []


def test_blind_prompt_hides_the_catalogue_and_garbage_is_rejected() -> None:
    chat = _scripted("I cannot help", "still no yaml")
    d = draft("R10", chat, guided=False)
    assert "roleAssignments" not in chat.seen[0][1]["content"]
    assert d.attempts == 2 and d.verdict and not d.verdict.ok
    assert compare(d) == {}


def test_llm_failure_is_recorded() -> None:
    def broken(messages: Any, tools: Any, fmt: Any) -> dict[str, Any]:
        raise ConnectionError("down")

    d = draft("R10", broken, guided=True)
    assert d.verdict is None and "LLM error" in d.first_errors[0]
