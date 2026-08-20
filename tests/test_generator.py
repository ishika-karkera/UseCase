import json

import pytest

from detectgen import generator

GOOD_RESULT = {
    "title": "Brute force login",
    "description": "desc",
    "mitre_techniques": ["T1110"],
    "log_sources": ["authentication"],
    "required_fields": ["srcip", "status"],
    "detection_logic": "logic",
    "dql_query": (
        "stream=authentication where action='LOGIN' | select srcip, "
        "count_if(status='FAILED') as failcount | groupby srcip | having failcount > 10"
    ),
    "false_positives": "fp",
    "severity": "high",
    "tuning_notes": "notes",
}
GOOD_RESPONSE = json.dumps(GOOD_RESULT)


class FakeBlock:
    def __init__(self, text):
        self.type = "text"
        self.text = text


class FakeThinkingBlock:
    """A non-text block with no .text attribute, like a real ThinkingBlock."""

    def __init__(self, thinking="pondering the query"):
        self.type = "thinking"
        self.thinking = thinking


class FakeResponse:
    def __init__(self, text, leading_blocks=()):
        self.content = list(leading_blocks) + [FakeBlock(text)]


class FakeMessages:
    def __init__(self, responses, leading_blocks=()):
        self._responses = list(responses)
        self._leading_blocks = leading_blocks
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return FakeResponse(item, leading_blocks=self._leading_blocks)


class FakeClient:
    def __init__(self, responses, leading_blocks=()):
        self.messages = FakeMessages(responses, leading_blocks=leading_blocks)


def test_generate_use_case_happy_path(monkeypatch):
    monkeypatch.setattr(generator.time, "sleep", lambda *_: None)
    client = FakeClient([GOOD_RESPONSE])

    result = generator.generate_use_case("Detect brute force logins", "CHEATSHEET TEXT", client=client)

    assert result["title"] == "Brute force login"
    assert result["_validator_issues"] == []
    assert len(client.messages.calls) == 1
    assert "CHEATSHEET TEXT" in client.messages.calls[0]["system"]


def test_generate_use_case_skips_thinking_block(monkeypatch):
    """A thinking block ahead of the text block must not break text extraction."""
    monkeypatch.setattr(generator.time, "sleep", lambda *_: None)
    client = FakeClient([GOOD_RESPONSE], leading_blocks=[FakeThinkingBlock()])

    result = generator.generate_use_case("Detect brute force logins", "CHEATSHEET TEXT", client=client)

    assert result["title"] == "Brute force login"
    assert result["dql_query"] == GOOD_RESULT["dql_query"]
    assert result["_validator_issues"] == []


def test_extract_text_raises_when_no_text_block():
    class ThinkingOnlyResponse:
        content = [FakeThinkingBlock()]

    with pytest.raises(generator.GenerationError, match="no text block"):
        generator._extract_text(ThinkingOnlyResponse())


def test_parse_response_accepts_uppercase_json_fence():
    fenced = "```JSON\n" + GOOD_RESPONSE + "\n```"
    data = generator._parse_response(fenced)
    assert data["title"] == "Brute force login"


def test_generate_use_case_retries_on_bad_json(monkeypatch):
    monkeypatch.setattr(generator.time, "sleep", lambda *_: None)
    client = FakeClient(["not json at all", GOOD_RESPONSE])

    result = generator.generate_use_case("Detect brute force logins", "CHEATSHEET TEXT", client=client)

    assert result["title"] == "Brute force login"
    assert len(client.messages.calls) == 2


def test_generate_use_case_fails_after_two_bad_json_responses(monkeypatch):
    monkeypatch.setattr(generator.time, "sleep", lambda *_: None)
    client = FakeClient(["not json", "still not json"])

    with pytest.raises(generator.GenerationError):
        generator.generate_use_case("Detect brute force logins", "CHEATSHEET TEXT", client=client)


def test_generate_use_case_repairs_invalid_query(monkeypatch):
    monkeypatch.setattr(generator.time, "sleep", lambda *_: None)
    bad_query_result = dict(GOOD_RESULT, dql_query="where status='FAILED'")
    client = FakeClient([json.dumps(bad_query_result), GOOD_RESPONSE])

    result = generator.generate_use_case("Detect brute force logins", "CHEATSHEET TEXT", client=client)

    assert result["dql_query"].startswith("stream=")
    assert result["_validator_issues"] == []
    assert len(client.messages.calls) == 2


def test_query_repair_keeps_original_non_query_fields(monkeypatch):
    """Only dql_query is taken from the repair response; the rest stays original."""
    monkeypatch.setattr(generator.time, "sleep", lambda *_: None)
    bad_query_result = dict(GOOD_RESULT, dql_query="where status='FAILED'")
    drifted_repair = dict(
        GOOD_RESULT,
        title="Something completely different",
        description="a scenario-blind rewrite",
        mitre_techniques=["T9999"],
        severity="low",
    )
    client = FakeClient([json.dumps(bad_query_result), json.dumps(drifted_repair)])

    result = generator.generate_use_case("Detect brute force logins", "CHEATSHEET TEXT", client=client)

    assert result["dql_query"] == GOOD_RESULT["dql_query"]
    assert result["title"] == GOOD_RESULT["title"]
    assert result["description"] == GOOD_RESULT["description"]
    assert result["mitre_techniques"] == GOOD_RESULT["mitre_techniques"]
    assert result["severity"] == GOOD_RESULT["severity"]
    assert result["_validator_issues"] == []


def test_validator_repair_prompt_includes_scenario(monkeypatch):
    monkeypatch.setattr(generator.time, "sleep", lambda *_: None)
    bad_query_result = dict(GOOD_RESULT, dql_query="where status='FAILED'")
    client = FakeClient([json.dumps(bad_query_result), GOOD_RESPONSE])

    generator.generate_use_case("Detect brute force logins", "CHEATSHEET TEXT", client=client)

    repair_call = client.messages.calls[1]
    assert "Detect brute force logins" in repair_call["messages"][0]["content"]


def test_generate_use_case_repairs_wrong_field_types(monkeypatch):
    """A response with wrong types goes through the existing schema repair path."""
    monkeypatch.setattr(generator.time, "sleep", lambda *_: None)
    bad_types = dict(GOOD_RESULT, dql_query={"query": "stream=authentication"})
    client = FakeClient([json.dumps(bad_types), GOOD_RESPONSE])

    result = generator.generate_use_case("Detect brute force logins", "CHEATSHEET TEXT", client=client)

    assert result["title"] == "Brute force login"
    assert len(client.messages.calls) == 2
    assert "dql_query" in client.messages.calls[1]["messages"][0]["content"]


def test_generate_use_case_fails_on_persistently_invalid_severity(monkeypatch):
    monkeypatch.setattr(generator.time, "sleep", lambda *_: None)
    bad_severity = json.dumps(dict(GOOD_RESULT, severity="extremely spicy"))
    client = FakeClient([bad_severity, bad_severity])

    with pytest.raises(generator.GenerationError):
        generator.generate_use_case("Detect brute force logins", "CHEATSHEET TEXT", client=client)

    assert len(client.messages.calls) == 2


def test_generate_use_case_rejects_non_string_list_items(monkeypatch):
    monkeypatch.setattr(generator.time, "sleep", lambda *_: None)
    bad_list = json.dumps(dict(GOOD_RESULT, mitre_techniques=[{"id": "T1110"}]))
    client = FakeClient([bad_list, GOOD_RESPONSE])

    result = generator.generate_use_case("Detect brute force logins", "CHEATSHEET TEXT", client=client)

    assert result["mitre_techniques"] == ["T1110"]
    assert len(client.messages.calls) == 2


def test_generate_use_case_transient_error_then_success(monkeypatch):
    monkeypatch.setattr(generator.time, "sleep", lambda *_: None)
    transient = Exception("rate limited")
    transient.status_code = 429
    client = FakeClient([transient, GOOD_RESPONSE])

    result = generator.generate_use_case("Detect brute force logins", "CHEATSHEET TEXT", client=client)

    assert result["title"] == "Brute force login"


def test_generate_use_case_non_transient_error_raises_immediately(monkeypatch):
    monkeypatch.setattr(generator.time, "sleep", lambda *_: None)
    non_transient = Exception("bad request")
    non_transient.status_code = 400
    client = FakeClient([non_transient])

    with pytest.raises(generator.GenerationError):
        generator.generate_use_case("Detect brute force logins", "CHEATSHEET TEXT", client=client)

    assert len(client.messages.calls) == 1


def test_generate_use_case_returns_with_issues_if_repair_still_invalid(monkeypatch):
    monkeypatch.setattr(generator.time, "sleep", lambda *_: None)
    bad_query_result = dict(GOOD_RESULT, dql_query="where status='FAILED'")
    still_bad_query_result = dict(GOOD_RESULT, dql_query="where status='FAILED' too")
    client = FakeClient([json.dumps(bad_query_result), json.dumps(still_bad_query_result)])

    result = generator.generate_use_case("Detect brute force logins", "CHEATSHEET TEXT", client=client)

    assert result["_validator_issues"] != []
    assert len(client.messages.calls) == 2
