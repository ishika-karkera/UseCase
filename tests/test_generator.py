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
        self.text = text


class FakeResponse:
    def __init__(self, text):
        self.content = [FakeBlock(text)]


class FakeMessages:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return FakeResponse(item)


class FakeClient:
    def __init__(self, responses):
        self.messages = FakeMessages(responses)


def test_generate_use_case_happy_path(monkeypatch):
    monkeypatch.setattr(generator.time, "sleep", lambda *_: None)
    client = FakeClient([GOOD_RESPONSE])

    result = generator.generate_use_case("Detect brute force logins", "CHEATSHEET TEXT", client=client)

    assert result["title"] == "Brute force login"
    assert result["_validator_issues"] == []
    assert len(client.messages.calls) == 1
    assert "CHEATSHEET TEXT" in client.messages.calls[0]["system"]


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
