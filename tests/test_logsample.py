import json

from detectgen import logsample


def test_extract_schema_hints_single_json_object():
    text = json.dumps({"user": "alice", "system": {"username": "alice"}})
    result = logsample.extract_schema_hints(text)
    assert result.startswith("Format: JSON\n")
    assert "system.username" in result
    assert "user" in result


def test_extract_schema_hints_json_lines():
    text = (
        '{"srcip": "10.0.0.5", "user": "alice", "system": {"username": "alice"}}\n'
        '{"srcip": "10.0.0.6", "user": "bob", "system": {"username": "bob"}}\n'
    )
    result = logsample.extract_schema_hints(text)
    assert result.startswith("Format: JSON-lines (2 lines)")
    assert "srcip" in result
    assert "system.username" in result


def test_extract_schema_hints_kv():
    text = (
        "srcip=10.0.0.5 dstport=22 action=LOGIN status=FAILED\n"
        "srcip=10.0.0.6 dstport=22 action=LOGIN status=PASSED\n"
    )
    result = logsample.extract_schema_hints(text)
    assert result.startswith("Format: key=value")
    for key in ("srcip", "dstport", "action", "status"):
        assert key in result


def test_extract_schema_hints_raw_text():
    text = "Jan 20 10:22:31 host sshd[1234]: Failed password for invalid user admin from 10.0.0.5 port 51515 ssh2"
    result = logsample.extract_schema_hints(text)
    assert result.startswith("Format: raw/unstructured text")
    assert "Failed password" in result


def test_extract_schema_hints_nested_array():
    text = json.dumps({"events": [{"parameters": [{"name": "x"}]}]})
    result = logsample.extract_schema_hints(text)
    assert "events[0].parameters[0].name" in result
