import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import onbuzz_bridge as bridge  # noqa: E402


def call(name, args):
    return f"\n**Calling {name}**\n\n```json\n{json.dumps({'toolId': name, 'parameters': args}, indent=2)}\n```\n"


def test_tool_calls_become_openai_calls_even_with_a_fence_in_an_argument():
    out = bridge.to_openai({"finishReason": "tool_calls", "content": call("a", {"x": "```json {"}) + call("b", {})})
    calls = out["choices"][0]["message"]["tool_calls"]
    assert [c["function"]["name"] for c in calls] == ["a", "b"]
    assert json.loads(calls[0]["function"]["arguments"]) == {"x": "```json {"}


def test_plain_reply_that_looks_like_a_call_stays_text():
    message = bridge.to_openai({"finishReason": "stop", "content": call("a", {})})["choices"][0]["message"]
    assert "tool_calls" not in message and "Calling a" in message["content"]


def test_unreadable_call_is_an_error_not_an_empty_reply():
    with pytest.raises(ValueError):
        bridge.to_openai({"finishReason": "tool_calls", "content": "?"})


def test_tool_results_are_merged_into_the_last_user_turn():
    tc = [{"id": str(i), "function": {"name": "a", "arguments": "{}"}} for i in range(2)]
    out = bridge.to_onbuzz({"model": "onbuzz/gpt-4.1-mini", "messages": [
        {"role": "system", "content": "S"}, {"role": "user", "content": "Q"},
        {"role": "assistant", "content": None, "tool_calls": tc},
        {"role": "tool", "tool_call_id": "0", "content": "R0"}, {"role": "tool", "tool_call_id": "1", "content": "R1"}]})
    assert out["model"] == "gpt-4.1-mini" and out["systemPrompt"] == "S"
    assert [m["role"] for m in out["messages"]] == ["user", "assistant"]
    assert "R0" in out["message"] and "R1" in out["message"]


def test_policy_block_is_recognised():
    assert bridge.BLOCKED.search("403 Your resource has been temporarily blocked because we detected behavior that may violate")
    assert not bridge.BLOCKED.search("429 rate limit")
