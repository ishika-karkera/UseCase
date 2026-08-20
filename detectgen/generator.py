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
