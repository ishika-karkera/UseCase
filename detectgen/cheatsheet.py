import json
import os

import openpyxl

# Bumped whenever _parse_workbook's output format changes, so an existing cache
# built by an older format is re-parsed instead of served stale.
CACHE_FORMAT_VERSION = 2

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
                # Cells are joined with a tab, never '|': a pipe would read as the
                # DQL pipe operator and turn a two-column row (query, explanation)
                # into what looks like a query piping into English prose.
                lines.append("\t".join(values))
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
        try:
            with open(cache_path) as f:
                cache = json.load(f)
            if (
                cache["format_version"] == CACHE_FORMAT_VERSION
                and cache["mtime"] == mtime
                and cache["source_path"] == path
            ):
                return cache["text"]
        except (json.JSONDecodeError, KeyError, OSError, TypeError):
            pass

    text = _parse_workbook(path)

    cache_dir = os.path.dirname(cache_path)
    if cache_dir:
        os.makedirs(cache_dir, exist_ok=True)
    with open(cache_path, "w") as f:
        json.dump(
            {
                "format_version": CACHE_FORMAT_VERSION,
                "mtime": mtime,
                "source_path": path,
                "text": text,
            },
            f,
        )

    return text
