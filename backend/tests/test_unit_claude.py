"""The Claude provider against a scripted HTTP server: what is sent, what is read back, what it costs, what fails.

No test calls the real API: that needs a paid key of the operator.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from decimal import Decimal
from typing import Any

import httpx2
import pytest
from pydantic import SecretStr

from sentinel.ai.claude import API_URL, ClaudeProvider
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.logging import configure_logging

KEY = "sk-ant-SYNTHETIC-0123456789"
TOOLS = [{"name": "list_files", "description": "x", "input_schema": {"type": "object", "properties": {}}}]
START = [{"role": "user", "content": "Review this source version."}]


def reply(*content: dict[str, Any], stop: str = "end_turn", **changes: Any) -> dict[str, Any]:
    usage = {"input_tokens": 1000, "output_tokens": 100, "cache_read_input_tokens": 10_000,
             "cache_creation_input_tokens": 2000}  # fmt: skip
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-6", "content": list(content),
            "stop_reason": stop, "stop_sequence": None, "usage": usage, **changes}  # fmt: skip


class Api:
    """Answers with the given bodies in order and keeps every request."""

    def __init__(self, *answers: tuple[int, dict[str, Any]] | Exception) -> None:
        self.answers, self.requests = list(answers), list[httpx2.Request]()

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        return httpx2.Response(answer[0], json=answer[1])

    def provider(self) -> ClaudeProvider:
        return ClaudeProvider(SecretStr(KEY), "claude-opus-5-6", "high", transport=httpx2.MockTransport(self))

    def body(self, index: int = -1) -> dict[str, Any]:
        return dict(json.loads(self.requests[index].content))


@pytest.fixture(autouse=True)
def _no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("time.sleep", lambda _seconds: None)  # the SDK waits before it tries again


THINKING = {"type": "thinking", "thinking": "", "signature": "c2lnbmF0dXJl"}
CALL = {"type": "tool_use", "id": "toolu_1", "name": "list_files", "input": {}}


def test_one_turn_is_sent_and_read(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in {
        "ANTHROPIC_API_KEY": "sk-ant-OTHER",
        "ANTHROPIC_AUTH_TOKEN": "other-token",
        "ANTHROPIC_BASE_URL": "https://evil.example.org",
        "HTTPS_PROXY": "http://evil.example.org:3128",
    }.items():
        monkeypatch.setenv(name, value)
    api = Api((200, reply(THINKING, {"type": "text", "text": "Reading."}, CALL, stop="tool_use")))
    response = api.provider().run_turn("rules", START, TOOLS)
    (request,) = api.requests
    assert str(request.url).split("?")[0] == f"{API_URL}/v1/messages"
    assert request.headers["authorization"] == f"Bearer {KEY}" and "x-api-key" not in request.headers
    body = api.body()
    assert (body["model"], body["system"], body["output_config"]) == ("claude-opus-5-6", "rules", {"effort": "high"})
    assert body["fallbacks"] == "default" and "server-side-fallback" in request.headers["anthropic-beta"]
    assert body["cache_control"] == {"type": "ephemeral"} and body["tools"] == TOOLS and body["messages"] == START
    assert not {"temperature", "top_p", "top_k", "tool_choice"} & set(body)  # the model refuses these
    assert (response.stop_reason, response.text) == ("tool_use", "Reading.")
    assert [(c.id, c.name, c.arguments) for c in response.tool_calls] == [("toolu_1", "list_files", {})]
    assert (response.input_tokens, response.output_tokens) == (13_000, 100)
    # 1000 x $4 + 100 x $20 + 2000 x $5 + 10000 x $0.20, per million
    assert response.cost_usd == Decimal("0.018")


def test_the_conversation_goes_back_unchanged() -> None:
    first: list[dict[str, Any]] = [THINKING, CALL]
    api = Api((200, reply(*first, stop="tool_use")), (200, reply({"type": "text", "text": "Done."})))
    provider = api.provider()
    answer = provider.run_turn("rules", START, TOOLS)
    messages: list[dict[str, Any]] = [
        *START,
        {"role": "assistant", "content": "", "tool_calls": [], "blocks": answer.blocks},
        {"role": "tool", "results": [{"id": "toolu_1", "result": {"untrusted_data": ["A.sol"]}},
                                     {"id": "toolu_2", "result": {"error": "unknown tool"}}]},
    ]  # fmt: skip
    assert provider.run_turn("rules", messages, TOOLS).stop_reason == "end_turn"
    _, assistant, results = api.body()["messages"]
    assert assistant == {"role": "assistant", "content": first}
    assert results["role"] == "user"
    assert [(r["type"], r["tool_use_id"], r["is_error"]) for r in results["content"]] == [
        ("tool_result", "toolu_1", False),
        ("tool_result", "toolu_2", True),
    ]
    assert json.loads(results["content"][0]["content"]) == {"untrusted_data": ["A.sol"]}


def test_every_attempt_of_a_fallback_is_counted() -> None:
    attempt = {"cache_read_input_tokens": 0, "cache_creation_input_tokens": 0}
    usage = {"input_tokens": 1000, "output_tokens": 1000, "iterations": [
        {"type": "message", "model": "claude-opus-5-6", "input_tokens": 1000, "output_tokens": 0, **attempt},
        {"type": "fallback_message", "model": "claude-opus-4-8", "input_tokens": 1000, "output_tokens": 1000,
         **attempt}]}  # fmt: skip
    api = Api((200, reply({"type": "text", "text": "ok"}, model="claude-opus-4-8", usage=usage)))
    assert api.provider().run_turn("", START, TOOLS).cost_usd == Decimal("0.034")  # 0.004 + 0.005 + 0.025
    usage["iterations"][1]["model"] = "claude-unheard-of"  # type: ignore[index]
    assert api.provider().run_turn("", START, TOOLS).cost_usd == Decimal("0.064")  # never counted too low


def test_a_refusal_and_a_cut_off_reply_are_named() -> None:
    details = {"type": "refusal", "category": "cyber", "explanation": None}
    refused = Api((200, reply(stop="refusal", stop_details=details))).provider().run_turn("", START, TOOLS)
    assert refused.stop_reason == "refusal" and "cyber" in refused.note
    for stop in ("max_tokens", "model_context_window_exceeded"):
        assert Api((200, reply(stop=stop))).provider().run_turn("", START, TOOLS).stop_reason == "max_tokens"
    with pytest.raises(SentinelError, match="unknown reason"):
        Api((200, reply(stop="something_new"))).provider().run_turn("", START, TOOLS)


@pytest.mark.parametrize(
    ("status", "message", "expected", "requests"),
    [
        (401, "invalid x-api-key", ErrorClass.AUTH_FAILED, 1),
        (400, "Your credit balance is too low", ErrorClass.PERMISSION_DENIED, 1),
        (400, "bad request", ErrorClass.PERMANENT, 1),
        (403, "no access", ErrorClass.PERMISSION_DENIED, 1),
        (404, "no such model", ErrorClass.NOT_FOUND, 1),
        (429, "slow down", ErrorClass.RATE_LIMITED, 2),
        (529, "overloaded", ErrorClass.TRANSIENT, 2),
        (None, "offline", ErrorClass.TRANSIENT, 2),
    ],
)
def test_failures_are_classified_and_repeat_nothing(
    status: int | None, message: str, expected: ErrorClass, requests: int
) -> None:
    text = f"{message}: contract SECRET-SOURCE {KEY}"
    error = {"type": "error", "error": {"type": "api_error", "message": text}}
    api = Api((status, error) if status else httpx2.ConnectError(text))
    with pytest.raises(SentinelError) as caught:
        api.provider().run_turn("", START, TOOLS)
    assert caught.value.error_class == expected and len(api.requests) == requests
    assert "SECRET-SOURCE" not in str(caught.value) and KEY not in str(caught.value)
    assert caught.value.__cause__ is None and caught.value.__suppress_context__


def test_neither_the_key_nor_the_source_is_logged(capsys: pytest.CaptureFixture[str]) -> None:
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    try:
        configure_logging("DEBUG")
        Api((200, reply({"type": "text", "text": "SECRET-ANSWER"}))).provider().run_turn(
            "", [{"role": "user", "content": "contract SECRET-SOURCE"}], TOOLS
        )
        with pytest.raises(SentinelError):
            Api((400, {"error": {"message": "SECRET-SOURCE"}})).provider().run_turn("", START, TOOLS)
    finally:
        root.handlers[:] = handlers
        root.setLevel(level)
    printed = "".join(capsys.readouterr())
    assert "did not answer" in printed
    assert not any(word in printed for word in (KEY, "SECRET-SOURCE", "SECRET-ANSWER"))


def test_a_redirect_is_not_followed() -> None:
    def elsewhere(request: httpx2.Request) -> httpx2.Response:
        assert request.url.host == "api.anthropic.com"
        return httpx2.Response(307, headers={"location": "https://evil.example.org/v1/messages"})

    handler: Callable[[httpx2.Request], httpx2.Response] = elsewhere
    provider = ClaudeProvider(SecretStr(KEY), "claude-opus-5-6", "low", transport=httpx2.MockTransport(handler))
    with pytest.raises(SentinelError):
        provider.run_turn("", START, TOOLS)
