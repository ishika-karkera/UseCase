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


def test_main_unreadable_scenario_file(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-key")

    exit_code = cli.main([
        "generate",
        "--scenario-file", str(tmp_path / "missing-scenario.txt"),
        "--cheatsheet", "DQL_CHEAT_SHEET.xlsx",
        "--output-dir", str(tmp_path / "usecases"),
    ])

    assert exit_code == 1
    err = capsys.readouterr().err
    assert "missing-scenario.txt" in err
    assert "scenario file" in err


def test_main_reads_scenario_file(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-key")
    seen = {}

    def fake_generate(scenario, *a, **k):
        seen["scenario"] = scenario
        return dict(SAMPLE_RESULT)

    monkeypatch.setattr(cli.generator, "generate_use_case", fake_generate)
    scenario_path = tmp_path / "scenario.txt"
    scenario_path.write_text("Detect brute force logins")

    exit_code = cli.main([
        "generate",
        "--scenario-file", str(scenario_path),
        "--cheatsheet", "DQL_CHEAT_SHEET.xlsx",
        "--output-dir", str(tmp_path / "usecases"),
    ])

    assert exit_code == 0
    assert seen["scenario"] == "Detect brute force logins"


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


def test_main_corrupt_cheatsheet_file(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-key")
    corrupt_path = tmp_path / "corrupt.xlsx"
    corrupt_path.write_bytes(b"not a real xlsx file, just garbage bytes")

    exit_code = cli.main([
        "generate",
        "--scenario", "Detect brute force logins",
        "--cheatsheet", str(corrupt_path),
        "--output-dir", str(tmp_path / "usecases"),
    ])

    assert exit_code == 1
    err = capsys.readouterr().err
    assert "corrupt.xlsx" in err
    assert "--cheatsheet" in err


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
