# detectgen/validator.py
import re

MODERN_STAGES = {"select", "groupby", "having", "duration", "limit", "last", "first", "timeslice"}
LEGACY_DIRECTIVES = {
    "_fetch", "_agg", "_checkif", "_store", "_retrieve",
    "_sort", "_trigger", "_export", "_limit", "_field", "_lookup",
}

STREAM_START_RE = re.compile(r"^\s*stream\s*(=|\bin\b)", re.IGNORECASE)


def _mask_string_literals(query: str) -> str:
    """Blank out the contents of quoted string literals.

    Pipes, parentheses and escaped quotes inside a string literal are data, not
    query structure, so they must not reach the structural checks. The literal's
    opening and closing quote characters are preserved (as is the overall
    length) so quote-balance counting still works; an escaped quote is replaced
    along with its backslash so it is not counted as a delimiter.
    """
    masked = []
    quote = None
    i = 0
    while i < len(query):
        char = query[i]
        if quote is None:
            masked.append(char)
            if char in ("'", '"'):
                quote = char
            i += 1
            continue
        if char == "\\" and i + 1 < len(query):
            masked.append("__")
            i += 2
            continue
        if char == quote:
            masked.append(char)
            quote = None
        else:
            masked.append("_")
        i += 1
    return "".join(masked)


def validate_query(query: str) -> list[str]:
    query = query.strip()

    if not query:
        return ["Query is empty."]

    masked = _mask_string_literals(query)

    issues = _check_balance(masked)

    if ">>" in masked or masked.lstrip().startswith("_"):
        issues += _check_legacy(masked)
    else:
        issues += _check_modern(masked)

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
