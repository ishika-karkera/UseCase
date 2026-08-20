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


def build_validator_repair_prompt(
    dql_query: str, issues: list[str], scenario: str | None = None
) -> str:
    issues_text = "\n".join(f"- {issue}" for issue in issues)
    parts = [
        "The DQL query below failed a structural syntax check. Fix the query so it "
        "passes, keeping the same detection intent. Respond again with ONLY a single "
        "JSON object (same schema as before). Only the dql_query value is used from "
        "this response; the other fields are kept from your earlier answer, so focus "
        "entirely on correcting the query."
    ]
    if scenario:
        parts.append(f"Original attack scenario:\n{scenario}")
    parts.append(f"Query:\n{dql_query}")
    parts.append(f"Issues found:\n{issues_text}")
    return "\n\n".join(parts)
