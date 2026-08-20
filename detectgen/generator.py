# detectgen/generator.py
import json
import time

import anthropic

from . import prompt as prompt_mod
from . import validator as validator_mod

DEFAULT_MODEL = "claude-sonnet-5"
TRANSIENT_STATUS_CODES = {429, 500, 502, 503, 504}

STRING_KEYS = (
    "title", "description", "detection_logic", "dql_query",
    "false_positives", "tuning_notes",
)
LIST_KEYS = ("mitre_techniques", "log_sources", "required_fields")
VALID_SEVERITIES = {"low", "medium", "high", "critical"}

REQUIRED_KEYS = set(STRING_KEYS) | set(LIST_KEYS) | {"severity"}


class GenerationError(Exception):
    pass


def _extract_text(response) -> str:
    """Pull the assistant text out of a response.

    Models with extended thinking enabled can emit a thinking block before the
    text block, so the text block cannot be located by position.
    """
    text_blocks = [
        block.text for block in response.content
        if getattr(block, "type", None) == "text"
    ]
    if not text_blocks:
        raise GenerationError("Anthropic API response contained no text block.")
    return text_blocks[0]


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
        except Exception as exc:
            status_code = getattr(exc, "status_code", None)
            if status_code not in TRANSIENT_STATUS_CODES or attempts >= 2:
                raise GenerationError(f"Anthropic API request failed: {exc}") from exc
            last_error = exc
            time.sleep(2)
        else:
            return _extract_text(response)
    raise GenerationError(f"Anthropic API request failed: {last_error}")


def _parse_response(raw_text: str) -> dict:
    text = raw_text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text[:4].lower() == "json":
            text = text[4:]
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("Response must be a single JSON object.")
    missing = REQUIRED_KEYS - set(data.keys())
    if missing:
        raise ValueError(f"Response is missing required keys: {sorted(missing)}")
    _check_types(data)
    return data


def _check_types(data: dict) -> None:
    problems = []
    for key in STRING_KEYS:
        if not isinstance(data[key], str):
            problems.append(f"'{key}' must be a string")
    for key in LIST_KEYS:
        value = data[key]
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            problems.append(f"'{key}' must be a list of strings")
    severity = data["severity"]
    if not isinstance(severity, str) or severity.lower() not in VALID_SEVERITIES:
        problems.append(
            "'severity' must be one of " + ", ".join(sorted(VALID_SEVERITIES))
        )
    if problems:
        raise ValueError("Response has invalid field types: " + "; ".join(problems))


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
        repair_message = prompt_mod.build_validator_repair_prompt(
            data["dql_query"], issues, scenario=scenario
        )
        raw_text = _call_model(client, model, system, repair_message)
        try:
            repaired = _parse_response(raw_text)
        except (json.JSONDecodeError, ValueError):
            pass
        else:
            # Only the query is taken from the repair response. Every other field
            # keeps the value from the first (scenario-aware) parse, so a repair
            # focused on query syntax cannot silently rewrite the use case.
            data["dql_query"] = repaired["dql_query"]
            issues = validator_mod.validate_query(data["dql_query"])

    data["_validator_issues"] = issues
    return data
