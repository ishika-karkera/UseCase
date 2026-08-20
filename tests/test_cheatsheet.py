import json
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


def test_load_cheatsheet_text_falls_back_on_corrupted_cache(tmp_path):
    cache_path = str(tmp_path / "cache.json")
    with open(cache_path, "w") as f:
        f.write("{not valid json,,,")

    text = cheatsheet.load_cheatsheet_text(XLSX_PATH, cache_path=cache_path)

    assert len(text) > 1000
    for sheet_name in SHEET_NAMES:
        assert sheet_name in text


def test_load_cheatsheet_text_falls_back_on_wrong_shaped_cache(tmp_path):
    cache_path = str(tmp_path / "cache.json")
    with open(cache_path, "w") as f:
        f.write('["valid json", "but a list, not a dict"]')

    text = cheatsheet.load_cheatsheet_text(XLSX_PATH, cache_path=cache_path)

    assert len(text) > 1000
    for sheet_name in SHEET_NAMES:
        assert sheet_name in text


def test_load_cheatsheet_text_ignores_cache_from_an_older_format(tmp_path):
    cache_path = str(tmp_path / "cache.json")
    cheatsheet.load_cheatsheet_text(XLSX_PATH, cache_path=cache_path)

    with open(cache_path) as f:
        cache = json.load(f)
    cache["format_version"] = cheatsheet.CACHE_FORMAT_VERSION - 1
    cache["text"] = "stale pipe-joined text"
    with open(cache_path, "w") as f:
        json.dump(cache, f)

    text = cheatsheet.load_cheatsheet_text(XLSX_PATH, cache_path=cache_path)
    assert text != "stale pipe-joined text"
    assert len(text) > 1000


def test_cheatsheet_rows_are_not_joined_with_the_dql_pipe(tmp_path):
    cache_path = str(tmp_path / "cache.json")
    text = cheatsheet.load_cheatsheet_text(XLSX_PATH, cache_path=cache_path)

    assert "\t" in text
    # A multi-cell row must never look like a query piping into prose.
    assert " | Returns" not in text
