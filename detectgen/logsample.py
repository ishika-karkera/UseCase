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
