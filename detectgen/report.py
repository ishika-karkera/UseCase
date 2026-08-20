import json
import os
import re
from datetime import date

INDEX_FILENAME = "index.json"


def _slugify(title: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    return slug or "use-case"


def _get_unique_path(output_dir: str, base_filename: str) -> str:
    """Find a unique path by appending -N suffix if the base filename exists."""
    path = os.path.join(output_dir, base_filename)
    if not os.path.exists(path):
        return path

    # File exists, need to disambiguate
    name, ext = os.path.splitext(base_filename)
    counter = 2
    while True:
        new_filename = f"{name}-{counter}{ext}"
        new_path = os.path.join(output_dir, new_filename)
        if not os.path.exists(new_path):
            return new_path
        counter += 1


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
    path = _get_unique_path(output_dir, filename)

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
