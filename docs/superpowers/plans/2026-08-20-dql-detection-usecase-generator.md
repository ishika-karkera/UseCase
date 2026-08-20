# DQL Detection Use Case Generator Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a Python CLI (`detectgen`) that generates a DQL detection use case (title, description, MITRE mapping, log requirements, detection logic, query, false positives, severity) from a free-text attack scenario and optional log samples, grounded on `DQL_CHEAT_SHEET.xlsx`.

**Architecture:** Six focused modules — `cheatsheet.py` (parses/caches the reference doc), `logsample.py` (extracts schema hints from sample logs), `prompt.py` (assembles LLM prompts), `generator.py` (calls the Anthropic API with retry/repair logic), `validator.py` (heuristic DQL structural linter), `report.py` (renders + saves markdown reports and an index) — wired together by `cli.py`.

**Tech Stack:** Python 3.10+, `anthropic` SDK, `openpyxl`, `pytest`, packaged with `pyproject.toml` / setuptools, entry point `detectgen`.

**Spec:** `docs/superpowers/specs/2026-08-20-dql-detection-usecase-generator-design.md`

## Global Constraints

- CLI only — no web UI or API service (this iteration).
- Anthropic API only — no multi-provider abstraction.
- Requires `ANTHROPIC_API_KEY` in the environment; the CLI fails fast if it's missing, before any parsing work.
- Default cheat sheet path: `DQL_CHEAT_SHEET.xlsx` in the project root; overridable via `--cheatsheet`.
- Default output directory: `usecases/`; overridable via `--output-dir`.
- The DQL validator is a heuristic structural linter, not a full grammar parser, by design.
- On LLM schema-mismatch or validator-flagged query issues: exactly one repair round-trip, not an open-ended retry loop.
- On transient Anthropic API errors (429/5xx-style `status_code`): exactly one bounded retry.
- Log sample files that are unreadable or empty: warn and continue without them, never fail the run.
- No test in the automated suite makes a real Anthropic API call.

---

## Task 1: Project Scaffolding + `cheatsheet.py`

**Files:**
- Create: `pyproject.toml`
- Create: `detectgen/__init__.py`
- Create: `detectgen/cheatsheet.py`
- Test: `tests/test_cheatsheet.py`

**Interfaces:**
- Produces: `cheatsheet.SHEET_NAMES: list[str]` (the 10 expected sheet names), `cheatsheet.load_cheatsheet_text(path: str = "DQL_CHEAT_SHEET.xlsx", cache_path: str = "data/cheatsheet_cache.json") -> str`, raises `FileNotFoundError` if `path` doesn't exist.

- [ ] **Step 1: Set up project scaffolding**

Create `pyproject.toml`:

```toml
[project]
name = "detectgen"
version = "0.1.0"
description = "Generate DQL detection use cases and queries from attack scenarios and log samples"
requires-python = ">=3.10"
dependencies = [
    "anthropic>=0.34",
    "openpyxl>=3.1",
]

[project.scripts]
detectgen = "detectgen.cli:main"

[project.optional-dependencies]
dev = ["pytest>=7.0"]

[build-system]
requires = ["setuptools>=68", "wheel"]
build-backend = "setuptools.build_meta"

[tool.setuptools.packages.find]
include = ["detectgen*"]
```

Create empty `detectgen/__init__.py` and an empty `detectgen/cheatsheet.py`.

Run: `pip install -e ".[dev]"`
Expected: install succeeds (pulls in `anthropic`, `openpyxl`, `pytest`).

- [ ] **Step 2: Write the failing test**

```python
# tests/test_cheatsheet.py
import os

import pytest

from detectgen import cheatsheet

SHEET_NAMES = cheatsheet.SHEET_NAMES
XLSX_PATH = "DQL_CHEAT_SHEET.xlsx"


def test_load_cheatsheet_text_covers_all_sheets(tmp_path):
    cache_path = str(tmp_path / "cache.json")
    text = cheatsheet.load_cheatsheet_text(XLSX_PATH, cache_path=cache_path)

    assert len(text) > 1000
    for sheet_name in SHEET_NAMES:
        assert sheet_name in text


def test_load_cheatsheet_text_missing_file_raises(tmp_path):
    missing_path = str(tmp_path / "missing.xlsx")
    with pytest.raises(FileNotFoundError, match="missing.xlsx"):
        cheatsheet.load_cheatsheet_text(missing_path, cache_path=str(tmp_path / "cache.json"))


def test_load_cheatsheet_text_uses_cache_on_second_call(tmp_path):
    cache_path = str(tmp_path / "cache.json")
    first = cheatsheet.load_cheatsheet_text(XLSX_PATH, cache_path=cache_path)

    assert os.path.exists(cache_path)
    second = cheatsheet.load_cheatsheet_text(XLSX_PATH, cache_path=cache_path)
    assert second == first
```

- [ ] **Step 3: Run test to verify it fails**

Run: `pytest tests/test_cheatsheet.py -v`
Expected: FAIL — `AttributeError: module 'detectgen.cheatsheet' has no attribute 'SHEET_NAMES'` (or similar, since `cheatsheet.py` is empty).

- [ ] **Step 4: Implement `cheatsheet.py`**

```python
# detectgen/cheatsheet.py
import json
import os

import openpyxl

SHEET_NAMES = [
    "Start Here",
    "Basic Syntax",
    "Pipeline Stages",
    "Functions Reference",
    "Legacy Directives",
    "Real Pipeline Examples",
    "Regex & Schema on Read",
    "More Query Patterns",
    "SQL to DQL Map",
    "Usage at a Glance",
]


def _parse_workbook(path: str) -> str:
    workbook = openpyxl.load_workbook(path, data_only=True)
    sections = []
    for sheet_name in workbook.sheetnames:
        sheet = workbook[sheet_name]
        lines = [f"## {sheet_name}"]
        for row in sheet.iter_rows():
            values = [str(cell.value) for cell in row if cell.value is not None]
            if values:
                lines.append(" | ".join(values))
        sections.append("\n".join(lines))
    return "\n\n".join(sections)


def load_cheatsheet_text(
    path: str = "DQL_CHEAT_SHEET.xlsx",
    cache_path: str = "data/cheatsheet_cache.json",
) -> str:
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"DQL cheat sheet not found at '{path}'. Pass --cheatsheet <path> to specify a different location."
        )

    mtime = os.path.getmtime(path)

    if os.path.exists(cache_path):
        with open(cache_path) as f:
            cache = json.load(f)
        if cache.get("mtime") == mtime and cache.get("source_path") == path:
            return cache["text"]

    text = _parse_workbook(path)

    cache_dir = os.path.dirname(cache_path)
    if cache_dir:
        os.makedirs(cache_dir, exist_ok=True)
    with open(cache_path, "w") as f:
        json.dump({"mtime": mtime, "source_path": path, "text": text}, f)

    return text
```

- [ ] **Step 5: Run test to verify it passes**

Run: `pytest tests/test_cheatsheet.py -v`
Expected: PASS (3 tests).

- [ ] **Step 6: Commit**

```bash
git add pyproject.toml detectgen/__init__.py detectgen/cheatsheet.py tests/test_cheatsheet.py
git commit -m "feat: add project scaffolding and cheat sheet loader"
```

---

## Task 2: `logsample.py`

**Files:**
- Create: `detectgen/logsample.py`
- Test: `tests/test_logsample.py`

**Interfaces:**
- Produces: `logsample.extract_schema_hints(text: str, max_excerpt_chars: int = 2000) -> str`

- [ ] **Step 1: Write the failing test**

```python
# tests/test_logsample.py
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_logsample.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'detectgen.logsample'`.

- [ ] **Step 3: Implement `logsample.py`**

```python
# detectgen/logsample.py
import json
import re


def _flatten_json(obj, prefix="", fields=None):
    if fields is None:
        fields = set()

    if isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else key
            fields.add(path)
            _flatten_json(value, path, fields)
    elif isinstance(obj, list):
        if obj:
            path = f"{prefix}[0]"
            _flatten_json(obj[0], path, fields)

    return fields


def _try_parse_json_lines(text: str):
    lines = [line for line in text.strip().splitlines() if line.strip()]
    if not lines:
        return None

    all_fields = set()
    for line in lines:
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            return None
        all_fields |= _flatten_json(parsed)

    return lines, all_fields


def _try_parse_kv(text: str):
    matches = re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)=([^\s,]+)", text)
    keys = sorted({key for key, _ in matches})
    if len(keys) < 2:
        return None
    return keys


def extract_schema_hints(text: str, max_excerpt_chars: int = 2000) -> str:
    text = text.strip()

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None

    if parsed is not None:
        fields = sorted(_flatten_json(parsed))
        return "Format: JSON\nFields: " + ", ".join(fields)

    lines_result = _try_parse_json_lines(text)
    if lines_result is not None:
        lines, fields = lines_result
        return f"Format: JSON-lines ({len(lines)} lines)\nFields: " + ", ".join(sorted(fields))

    kv_keys = _try_parse_kv(text)
    if kv_keys is not None:
        return "Format: key=value\nFields: " + ", ".join(kv_keys)

    excerpt = text[:max_excerpt_chars]
    return "Format: raw/unstructured text\nExcerpt:\n" + excerpt
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_logsample.py -v`
Expected: PASS (5 tests).

- [ ] **Step 5: Commit**

```bash
git add detectgen/logsample.py tests/test_logsample.py
git commit -m "feat: add log sample schema hint extraction"
```

---

## Task 3: `validator.py`

**Files:**
- Create: `detectgen/validator.py`
- Test: `tests/test_validator.py`

**Interfaces:**
- Produces: `validator.validate_query(query: str) -> list[str]` (empty list = no issues found).

- [ ] **Step 1: Write the failing test**

```python
# tests/test_validator.py
from detectgen import validator

POSITIVE_QUERIES = [
    "stream=firewall where (srctype='PRIVATE' or whitelist='InternalIP') and not "
    "(left(dstip,3) between 224 and 239) and action='PACKET_ALLOWED' and dstip is not null "
    "and srcip is not null | duration 1h | select srcip, dstip, count(*) as PassedCount "
    "| groupby srcip, dstip | having PassedCount > 20000",

    "stream=authentication where action='LOGIN' | duration 15m | select srcip, system, "
    "count_if(status='FAILED') as failcount, count_if(status='PASSED') as passcount "
    "| groupby srcip, system | having failcount >= 50 and failcount >= passcount * 5",

    "stream=authentication where action='LOGIN' and status='PASSED' | select user, system, "
    "distinct_count(srcip) as CntSrcIP | groupby user, system | having CntSrcIP > 3",

    "stream=firewall | groupby dstip | select dstip, percentage_of(dstport==23), "
    "ratio_of(dstport==23) | having percentage_of_col1 > 0",
]


def test_positive_examples_have_no_issues():
    for query in POSITIVE_QUERIES:
        assert validator.validate_query(query) == []


def test_missing_stream_is_flagged():
    issues = validator.validate_query("where dstport=22 | select dstip")
    assert any("must start with" in issue for issue in issues)


def test_having_without_groupby_is_flagged():
    issues = validator.validate_query(
        "stream=firewall where dstport=22 | select dstip, count(*) as cnt | having cnt > 10"
    )
    assert any("having" in issue.lower() and "groupby" in issue.lower() for issue in issues)


def test_unknown_stage_is_flagged():
    issues = validator.validate_query("stream=firewall | foobar dstip")
    assert any("foobar" in issue for issue in issues)


def test_unbalanced_quotes_are_flagged():
    issues = validator.validate_query("stream=firewall where dstip='10.0.0.1 | select dstip")
    assert any("quote" in issue.lower() for issue in issues)


def test_legacy_style_positive_example():
    issues = validator.validate_query(
        "_fetch * from event where $Stream=SIGNALS group count_unique $SuspectHost limit 100"
    )
    assert issues == []


def test_legacy_style_missing_fetch_is_flagged():
    issues = validator.validate_query("_sort by srcip ASC >> _limit 10")
    assert any("_fetch" in issue for issue in issues)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_validator.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'detectgen.validator'`.

- [ ] **Step 3: Implement `validator.py`**

```python
# detectgen/validator.py
import re

MODERN_STAGES = {"select", "groupby", "having", "duration", "limit", "last", "first", "timeslice"}
LEGACY_DIRECTIVES = {
    "_fetch", "_agg", "_checkif", "_store", "_retrieve",
    "_sort", "_trigger", "_export", "_limit", "_field", "_lookup",
}

STREAM_START_RE = re.compile(r"^\s*stream\s*(=|\bin\b)", re.IGNORECASE)


def validate_query(query: str) -> list[str]:
    query = query.strip()

    if not query:
        return ["Query is empty."]

    issues = _check_balance(query)

    if ">>" in query:
        issues += _check_legacy(query)
    else:
        issues += _check_modern(query)

    return issues


def _check_balance(query: str) -> list[str]:
    issues = []
    if query.count("'") % 2 != 0:
        issues.append("Unbalanced single quotes.")
    if query.count('"') % 2 != 0:
        issues.append("Unbalanced double quotes.")
    if query.count("(") != query.count(")"):
        issues.append("Unbalanced parentheses.")
    return issues


def _check_modern(query: str) -> list[str]:
    issues = []
    if not STREAM_START_RE.match(query):
        issues.append("Query must start with 'stream=<name>', 'stream=*', or 'stream in (...)'.")

    segments = query.split("|")
    saw_groupby = False
    for i, segment in enumerate(segments):
        segment = segment.strip()
        if i == 0 or not segment:
            continue
        words = segment.split()
        first_word = words[0].lower() if words else ""
        if first_word == "groupby":
            saw_groupby = True
        if first_word == "having" and not saw_groupby:
            issues.append("'having' is used without a preceding 'groupby'.")
        if first_word and first_word not in MODERN_STAGES:
            issues.append(f"Unrecognized pipe stage '{first_word}'.")
    return issues


def _check_legacy(query: str) -> list[str]:
    issues = []
    segments = [s.strip() for s in query.split(">>") if s.strip()]
    if not segments or not segments[0].split()[0].lower().startswith("_fetch"):
        issues.append("Legacy-style query must start with '_fetch'.")
    for segment in segments:
        words = segment.split()
        first_word = words[0] if words else ""
        if first_word.lower() not in LEGACY_DIRECTIVES:
            issues.append(f"Unrecognized legacy directive '{first_word}'.")
    return issues
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_validator.py -v`
Expected: PASS (7 tests).

- [ ] **Step 5: Commit**

```bash
git add detectgen/validator.py tests/test_validator.py
git commit -m "feat: add heuristic DQL structural validator"
```

---

## Task 4: `prompt.py`

**Files:**
- Create: `detectgen/prompt.py`
- Test: `tests/test_prompt.py`

**Interfaces:**
- Produces: `prompt.build_system_prompt(cheatsheet_text: str) -> str`, `prompt.build_user_prompt(scenario: str, log_hints: list[str] | None = None) -> str`, `prompt.build_repair_prompt(previous_response: str, problem: str) -> str`, `prompt.build_validator_repair_prompt(dql_query: str, issues: list[str]) -> str`

- [ ] **Step 1: Write the failing test**

```python
# tests/test_prompt.py
from detectgen import prompt


def test_build_system_prompt_includes_cheatsheet_and_schema():
    result = prompt.build_system_prompt("SOME CHEATSHEET TEXT")
    assert "SOME CHEATSHEET TEXT" in result
    assert "mitre_techniques" in result
    assert "dql_query" in result


def test_build_user_prompt_includes_scenario_and_hints():
    result = prompt.build_user_prompt(
        "Detect brute force logins",
        ["Format: key=value\nFields: srcip, status"],
    )
    assert "Detect brute force logins" in result
    assert "srcip" in result


def test_build_user_prompt_without_hints():
    result = prompt.build_user_prompt("Detect brute force logins")
    assert "Detect brute force logins" in result
    assert "Sample log schema hints" not in result


def test_build_repair_prompt_includes_previous_response_and_problem():
    result = prompt.build_repair_prompt("not json", "invalid JSON")
    assert "not json" in result
    assert "invalid JSON" in result


def test_build_validator_repair_prompt_includes_query_and_issues():
    result = prompt.build_validator_repair_prompt("stream=x", ["bad issue"])
    assert "stream=x" in result
    assert "bad issue" in result
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_prompt.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'detectgen.prompt'`.

- [ ] **Step 3: Implement `prompt.py`**

```python
# detectgen/prompt.py
OUTPUT_SCHEMA_INSTRUCTIONS = """
Respond with ONLY a single JSON object (no markdown fences, no commentary) with exactly these keys:
{
  "title": "string",
  "description": "string",
  "mitre_techniques": ["string", ...],
  "log_sources": ["string", ...],
  "required_fields": ["string", ...],
  "detection_logic": "string",
  "dql_query": "string",
  "false_positives": "string",
  "severity": "low | medium | high | critical",
  "tuning_notes": "string"
}
mitre_techniques must be an empty array if no clean ATT&CK mapping applies. Do not invent a mapping.
"""


def build_system_prompt(cheatsheet_text: str) -> str:
    return (
        "You are a detection engineering assistant that writes detection use cases "
        "and DQL (DNIF Query Language) queries.\n\n"
        "Below is the authoritative DQL reference. Every query you write must use only "
        "syntax, pipe stages, functions, and directives documented here.\n\n"
        f"{cheatsheet_text}\n\n"
        f"{OUTPUT_SCHEMA_INSTRUCTIONS}"
    )


def build_user_prompt(scenario: str, log_hints: list[str] | None = None) -> str:
    parts = [f"Attack scenario:\n{scenario}"]
    if log_hints:
        parts.append("Sample log schema hints:\n" + "\n\n".join(log_hints))
    return "\n\n".join(parts)


def build_repair_prompt(previous_response: str, problem: str) -> str:
    return (
        "Your previous response did not match the required format.\n"
        f"Problem: {problem}\n\n"
        f"Your previous response was:\n{previous_response}\n\n"
        "Respond again with ONLY the corrected single JSON object, following the schema exactly."
    )


def build_validator_repair_prompt(dql_query: str, issues: list[str]) -> str:
    issues_text = "\n".join(f"- {issue}" for issue in issues)
    return (
        "The DQL query below failed a structural syntax check. Fix the query so it "
        "passes, keeping the same detection intent. Respond again with ONLY the "
        "corrected single JSON object (same schema as before), with the dql_query field fixed.\n\n"
        f"Query:\n{dql_query}\n\nIssues found:\n{issues_text}"
    )
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_prompt.py -v`
Expected: PASS (5 tests).

- [ ] **Step 5: Commit**

```bash
git add detectgen/prompt.py tests/test_prompt.py
git commit -m "feat: add LLM prompt assembly"
```

---

## Task 5: `generator.py`

**Files:**
- Create: `detectgen/generator.py`
- Test: `tests/test_generator.py`

**Interfaces:**
- Consumes: `prompt.build_system_prompt`, `prompt.build_user_prompt`, `prompt.build_repair_prompt`, `prompt.build_validator_repair_prompt` (Task 4); `validator.validate_query` (Task 3).
- Produces: `generator.GenerationError(Exception)`, `generator.generate_use_case(scenario: str, cheatsheet_text: str, log_hints: list[str] | None = None, client=None, model=generator.DEFAULT_MODEL) -> dict`. The returned dict has all keys from the output schema plus `_validator_issues: list[str]`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_generator.py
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_generator.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'detectgen.generator'`.

- [ ] **Step 3: Implement `generator.py`**

```python
# detectgen/generator.py
import json
import time

import anthropic

from . import prompt as prompt_mod
from . import validator as validator_mod

DEFAULT_MODEL = "claude-sonnet-5"
TRANSIENT_STATUS_CODES = {429, 500, 502, 503, 504}

REQUIRED_KEYS = {
    "title", "description", "mitre_techniques", "log_sources",
    "required_fields", "detection_logic", "dql_query",
    "false_positives", "severity", "tuning_notes",
}


class GenerationError(Exception):
    pass


def _call_model(client, model, system, user_message):
    attempts = 0
    last_error = None
    while attempts < 2:
        attempts += 1
        try:
            response = client.messages.create(
                model=model,
                max_tokens=4096,
                system=system,
                messages=[{"role": "user", "content": user_message}],
            )
            return response.content[0].text
        except Exception as exc:
            status_code = getattr(exc, "status_code", None)
            if status_code not in TRANSIENT_STATUS_CODES or attempts >= 2:
                raise GenerationError(f"Anthropic API request failed: {exc}") from exc
            last_error = exc
            time.sleep(2)
    raise GenerationError(f"Anthropic API request failed: {last_error}")


def _parse_response(raw_text: str) -> dict:
    text = raw_text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:]
    data = json.loads(text)
    missing = REQUIRED_KEYS - set(data.keys())
    if missing:
        raise ValueError(f"Response is missing required keys: {sorted(missing)}")
    return data


def generate_use_case(
    scenario: str,
    cheatsheet_text: str,
    log_hints: list[str] | None = None,
    client=None,
    model: str = DEFAULT_MODEL,
) -> dict:
    client = client or anthropic.Anthropic()
    system = prompt_mod.build_system_prompt(cheatsheet_text)
    user_message = prompt_mod.build_user_prompt(scenario, log_hints)

    raw_text = _call_model(client, model, system, user_message)
    try:
        data = _parse_response(raw_text)
    except (json.JSONDecodeError, ValueError) as exc:
        repair_message = prompt_mod.build_repair_prompt(raw_text, str(exc))
        raw_text = _call_model(client, model, system, repair_message)
        try:
            data = _parse_response(raw_text)
        except (json.JSONDecodeError, ValueError) as exc2:
            raise GenerationError(
                f"Model response did not match the required schema after retry. "
                f"Last raw response:\n{raw_text}"
            ) from exc2

    issues = validator_mod.validate_query(data["dql_query"])
    if issues:
        repair_message = prompt_mod.build_validator_repair_prompt(data["dql_query"], issues)
        raw_text = _call_model(client, model, system, repair_message)
        try:
            repaired = _parse_response(raw_text)
            data = repaired
            issues = validator_mod.validate_query(repaired["dql_query"])
        except (json.JSONDecodeError, ValueError):
            pass

    data["_validator_issues"] = issues
    return data
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_generator.py -v`
Expected: PASS (5 tests).

- [ ] **Step 5: Commit**

```bash
git add detectgen/generator.py tests/test_generator.py
git commit -m "feat: add LLM-backed use case generator with retry and repair"
```

---

## Task 6: `report.py`

**Files:**
- Create: `detectgen/report.py`
- Test: `tests/test_report.py`

**Interfaces:**
- Consumes: a use-case dict shaped like `generator.generate_use_case`'s return value (Task 5).
- Produces: `report.save_report(use_case: dict, output_dir: str = "usecases", today: "datetime.date | None" = None) -> str` (returns the saved file path).

- [ ] **Step 1: Write the failing test**

```python
# tests/test_report.py
import json
import os
from datetime import date

from detectgen import report

SAMPLE_USE_CASE = {
    "title": "Brute Force Login Detection",
    "description": "Detects repeated failed logins.",
    "mitre_techniques": ["T1110"],
    "log_sources": ["authentication"],
    "required_fields": ["srcip", "status"],
    "detection_logic": "Counts failed vs passed logins per source IP.",
    "dql_query": (
        "stream=authentication where action='LOGIN' | select srcip, "
        "count_if(status='FAILED') as failcount | groupby srcip | having failcount > 10"
    ),
    "false_positives": "Shared NAT IPs may trigger this.",
    "severity": "high",
    "tuning_notes": "Adjust the threshold per environment.",
    "_validator_issues": [],
}


def test_save_report_writes_expected_markdown_sections(tmp_path):
    output_dir = str(tmp_path / "usecases")
    path = report.save_report(SAMPLE_USE_CASE, output_dir=output_dir, today=date(2026, 8, 20))

    assert path == os.path.join(output_dir, "2026-08-20-brute-force-login-detection.md")
    content = open(path).read()
    assert "# Brute Force Login Detection" in content
    assert "## MITRE ATT&CK Techniques" in content
    assert "T1110" in content
    assert "stream=authentication" in content
    assert "⚠" not in content


def test_save_report_includes_warning_banner_when_issues_present(tmp_path):
    output_dir = str(tmp_path / "usecases")
    use_case = dict(SAMPLE_USE_CASE, _validator_issues=["Unbalanced parentheses."])
    path = report.save_report(use_case, output_dir=output_dir, today=date(2026, 8, 20))

    content = open(path).read()
    assert "⚠" in content
    assert "Unbalanced parentheses." in content


def test_save_report_updates_index_json(tmp_path):
    output_dir = str(tmp_path / "usecases")
    report.save_report(SAMPLE_USE_CASE, output_dir=output_dir, today=date(2026, 8, 20))
    second_use_case = dict(SAMPLE_USE_CASE, title="Second Use Case")
    report.save_report(second_use_case, output_dir=output_dir, today=date(2026, 8, 21))

    index_path = os.path.join(output_dir, "index.json")
    index = json.load(open(index_path))

    assert len(index) == 2
    assert index[0]["title"] == "Brute Force Login Detection"
    assert index[0]["mitre_techniques"] == ["T1110"]
    assert index[1]["title"] == "Second Use Case"
    assert index[1]["date"] == "2026-08-21"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_report.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'detectgen.report'`.

- [ ] **Step 3: Implement `report.py`**

```python
# detectgen/report.py
import json
import os
import re
from datetime import date

INDEX_FILENAME = "index.json"


def _slugify(title: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    return slug or "use-case"


def _render_markdown(use_case: dict) -> str:
    issues = use_case.get("_validator_issues") or []
    lines = [f"# {use_case['title']}", ""]
    if issues:
        lines.append("> ⚠ syntax check flagged possible issues — review before deploying")
        for issue in issues:
            lines.append(f"> - {issue}")
        lines.append("")
    lines += [
        "## Description",
        use_case["description"],
        "",
        "## MITRE ATT&CK Techniques",
        ", ".join(use_case["mitre_techniques"]) if use_case["mitre_techniques"] else "None identified",
        "",
        "## Log Sources",
        ", ".join(use_case["log_sources"]),
        "",
        "## Required Fields",
        ", ".join(use_case["required_fields"]),
        "",
        "## Detection Logic",
        use_case["detection_logic"],
        "",
        "## DQL Query",
        "```",
        use_case["dql_query"],
        "```",
        "",
        "## Severity",
        use_case["severity"],
        "",
        "## False Positives",
        use_case["false_positives"],
        "",
        "## Tuning Notes",
        use_case["tuning_notes"],
        "",
    ]
    return "\n".join(lines)


def save_report(use_case: dict, output_dir: str = "usecases", today: date | None = None) -> str:
    today = today or date.today()
    os.makedirs(output_dir, exist_ok=True)

    slug = _slugify(use_case["title"])
    filename = f"{today.isoformat()}-{slug}.md"
    path = os.path.join(output_dir, filename)

    with open(path, "w") as f:
        f.write(_render_markdown(use_case))

    _update_index(output_dir, use_case, path, today)
    return path


def _update_index(output_dir: str, use_case: dict, path: str, today: date) -> None:
    index_path = os.path.join(output_dir, INDEX_FILENAME)
    if os.path.exists(index_path):
        with open(index_path) as f:
            index = json.load(f)
    else:
        index = []

    index.append({
        "title": use_case["title"],
        "mitre_techniques": use_case["mitre_techniques"],
        "severity": use_case["severity"],
        "date": today.isoformat(),
        "path": path,
    })

    with open(index_path, "w") as f:
        json.dump(index, f, indent=2)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_report.py -v`
Expected: PASS (3 tests).

- [ ] **Step 5: Commit**

```bash
git add detectgen/report.py tests/test_report.py
git commit -m "feat: add markdown report rendering and use case index"
```

---

## Task 7: `cli.py`

**Files:**
- Create: `detectgen/cli.py`
- Test: `tests/test_cli.py`

**Interfaces:**
- Consumes: `cheatsheet.load_cheatsheet_text` (Task 1), `logsample.extract_schema_hints` (Task 2), `generator.generate_use_case` / `generator.GenerationError` (Task 5), `report.save_report` (Task 6).
- Produces: `cli.build_arg_parser() -> argparse.ArgumentParser`, `cli.main(argv: list[str] | None = None) -> int`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_cli.py
import os

from detectgen import cli

SAMPLE_RESULT = {
    "title": "Brute Force Login Detection",
    "description": "d",
    "mitre_techniques": [],
    "log_sources": ["authentication"],
    "required_fields": ["srcip"],
    "detection_logic": "l",
    "dql_query": "stream=authentication | select srcip | groupby srcip",
    "false_positives": "fp",
    "severity": "medium",
    "tuning_notes": "t",
    "_validator_issues": [],
}


def test_main_requires_api_key(monkeypatch, capsys):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    exit_code = cli.main(["generate", "--scenario", "test"])
    assert exit_code == 1
    assert "ANTHROPIC_API_KEY" in capsys.readouterr().err


def test_main_requires_scenario(monkeypatch, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-key")
    exit_code = cli.main(["generate"])
    assert exit_code == 1
    assert "--scenario" in capsys.readouterr().err


def test_main_happy_path(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-key")
    monkeypatch.setattr(cli.generator, "generate_use_case", lambda *a, **k: dict(SAMPLE_RESULT))

    output_dir = str(tmp_path / "usecases")
    exit_code = cli.main([
        "generate",
        "--scenario", "Detect brute force logins",
        "--cheatsheet", "DQL_CHEAT_SHEET.xlsx",
        "--output-dir", output_dir,
    ])

    assert exit_code == 0
    out = capsys.readouterr().out
    assert "Saved detection use case to" in out
    saved_files = os.listdir(output_dir)
    assert any(f.endswith(".md") for f in saved_files)


def test_main_missing_cheatsheet_file(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-key")
    exit_code = cli.main([
        "generate",
        "--scenario", "Detect brute force logins",
        "--cheatsheet", str(tmp_path / "missing.xlsx"),
        "--output-dir", str(tmp_path / "usecases"),
    ])
    assert exit_code == 1
    assert "missing.xlsx" in capsys.readouterr().err


def test_main_warns_on_unreadable_log_sample(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-key")
    monkeypatch.setattr(cli.generator, "generate_use_case", lambda *a, **k: dict(SAMPLE_RESULT))

    exit_code = cli.main([
        "generate",
        "--scenario", "Detect brute force logins",
        "--log-sample", str(tmp_path / "missing.log"),
        "--cheatsheet", "DQL_CHEAT_SHEET.xlsx",
        "--output-dir", str(tmp_path / "usecases"),
    ])

    assert exit_code == 0
    assert "Warning" in capsys.readouterr().err
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_cli.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'detectgen.cli'`.

- [ ] **Step 3: Implement `cli.py`**

```python
# detectgen/cli.py
import argparse
import os
import sys

from . import cheatsheet
from . import generator
from . import logsample
from . import report

DEFAULT_CHEATSHEET_PATH = "DQL_CHEAT_SHEET.xlsx"
DEFAULT_OUTPUT_DIR = "usecases"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="detectgen")
    subparsers = parser.add_subparsers(dest="command", required=True)

    generate = subparsers.add_parser("generate", help="Generate a detection use case from a scenario")
    generate.add_argument("--scenario", help="Scenario text")
    generate.add_argument("--scenario-file", help="Path to a file containing the scenario text")
    generate.add_argument("--log-sample", action="append", default=[], help="Path to a log sample file (repeatable)")
    generate.add_argument("--cheatsheet", default=DEFAULT_CHEATSHEET_PATH, help="Path to the DQL cheat sheet xlsx")
    generate.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR, help="Directory to save the generated report")

    return parser


def _read_scenario(args) -> str:
    if args.scenario:
        return args.scenario
    if args.scenario_file:
        with open(args.scenario_file) as f:
            return f.read()
    raise ValueError("one of --scenario or --scenario-file is required.")


def _collect_log_hints(paths: list[str]) -> list[str]:
    hints = []
    for path in paths:
        try:
            with open(path) as f:
                text = f.read()
        except OSError as exc:
            print(f"Warning: could not read log sample '{path}': {exc}. Continuing without it.", file=sys.stderr)
            continue
        if not text.strip():
            print(f"Warning: log sample '{path}' is empty. Continuing without it.", file=sys.stderr)
            continue
        hints.append(logsample.extract_schema_hints(text))
    return hints


def main(argv: list[str] | None = None) -> int:
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("Error: ANTHROPIC_API_KEY is not set. Export it before running detectgen.", file=sys.stderr)
        return 1

    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        scenario = _read_scenario(args)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    log_hints = _collect_log_hints(args.log_sample)

    try:
        cheatsheet_text = cheatsheet.load_cheatsheet_text(args.cheatsheet)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    try:
        use_case = generator.generate_use_case(scenario, cheatsheet_text, log_hints=log_hints)
    except generator.GenerationError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    path = report.save_report(use_case, output_dir=args.output_dir)
    print(f"Saved detection use case to {path}")
    if use_case.get("_validator_issues"):
        print(
            "Warning: syntax check flagged possible issues in the generated query. Review the report.",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_cli.py -v`
Expected: PASS (5 tests).

- [ ] **Step 5: Commit**

```bash
git add detectgen/cli.py tests/test_cli.py
git commit -m "feat: add detectgen CLI entry point"
```

---

## Task 8: Manual Smoke Test Script + README

**Files:**
- Create: `scripts/smoke_test.py`
- Create: `README.md`

**Interfaces:**
- Consumes: `detectgen.cli.main` (Task 7). This task adds no importable interfaces for other tasks — it is the final, user-facing wrap-up.

- [ ] **Step 1: Write the manual smoke-test script**

This script makes a real Anthropic API call and is never run by `pytest` — it's a manual end-to-end check against the live API.

```python
# scripts/smoke_test.py
"""Manual end-to-end smoke test against the real Anthropic API.

Not part of the automated test suite. Run explicitly:
    ANTHROPIC_API_KEY=... python scripts/smoke_test.py
"""
import sys

from detectgen import cli


def main() -> int:
    return cli.main([
        "generate",
        "--scenario",
        "An attacker is attempting to brute-force SSH logins against a jump host "
        "from a single external IP address.",
        "--output-dir",
        "usecases",
    ])


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 2: Run the smoke test manually to confirm end-to-end behavior**

Run: `ANTHROPIC_API_KEY=<your-key> python scripts/smoke_test.py`
Expected: prints `Saved detection use case to usecases/<date>-...md`; open that file and confirm it contains a title, description, a DQL query starting with `stream=`, and the other required sections.

- [ ] **Step 3: Write the README**

```markdown
# detectgen

Generates DQL (DNIF Query Language) detection use cases and queries from
free-text attack scenarios and optional log samples, grounded on
`DQL_CHEAT_SHEET.xlsx`.

## Install

    pip install -e ".[dev]"

## Usage

    export ANTHROPIC_API_KEY=<your-key>
    detectgen generate --scenario "Brute-force SSH login attempts against a jump host"

Optional flags:

    --scenario-file <path>       read the scenario from a file instead of --scenario
    --log-sample <path>          attach a sample log file (repeatable); field names
                                  found in it are used to ground the generated query
    --cheatsheet <path>          override the DQL cheat sheet location
                                  (default: DQL_CHEAT_SHEET.xlsx)
    --output-dir <path>          where reports are saved (default: usecases/)

Each run saves a markdown report under `usecases/` and appends an entry to
`usecases/index.json`.

## Tests

    pytest
```

- [ ] **Step 4: Run the full test suite to confirm nothing broke**

Run: `pytest -v`
Expected: all tests from Tasks 1-7 PASS (no tests added in this task run automatically).

- [ ] **Step 5: Commit**

```bash
git add scripts/smoke_test.py README.md
git commit -m "docs: add README and manual smoke-test script"
```
