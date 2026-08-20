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


def test_save_report_recovers_from_corrupted_index(tmp_path, capsys):
    output_dir = str(tmp_path / "usecases")
    os.makedirs(output_dir)
    index_path = os.path.join(output_dir, "index.json")
    with open(index_path, "w") as f:
        f.write("{not valid json,,,")

    path = report.save_report(SAMPLE_USE_CASE, output_dir=output_dir, today=date(2026, 8, 20))

    assert os.path.exists(path)
    assert "corrupted or unreadable" in capsys.readouterr().err

    index = json.load(open(index_path))
    assert len(index) == 1
    assert index[0]["title"] == "Brute Force Login Detection"


def test_save_report_leaves_valid_json_index_and_no_temp_file(tmp_path):
    output_dir = str(tmp_path / "usecases")
    report.save_report(SAMPLE_USE_CASE, output_dir=output_dir, today=date(2026, 8, 20))

    index_path = os.path.join(output_dir, "index.json")
    index = json.load(open(index_path))
    assert isinstance(index, list)
    assert not os.path.exists(index_path + ".tmp")


def test_save_report_disambiguates_same_day_collisions(tmp_path):
    output_dir = str(tmp_path / "usecases")

    # Create two use cases with the same title but different descriptions
    first_use_case = dict(SAMPLE_USE_CASE, description="First description")
    second_use_case = dict(SAMPLE_USE_CASE, description="Second description")

    # Save both on the same day
    path1 = report.save_report(first_use_case, output_dir=output_dir, today=date(2026, 8, 20))
    path2 = report.save_report(second_use_case, output_dir=output_dir, today=date(2026, 8, 20))

    # Paths should be different
    assert path1 != path2
    assert path1 == os.path.join(output_dir, "2026-08-20-brute-force-login-detection.md")
    assert path2 == os.path.join(output_dir, "2026-08-20-brute-force-login-detection-2.md")

    # Both files should exist
    assert os.path.exists(path1)
    assert os.path.exists(path2)

    # Each file should contain its own description, not the other's
    content1 = open(path1).read()
    content2 = open(path2).read()

    assert "First description" in content1
    assert "First description" not in content2
    assert "Second description" in content2
    assert "Second description" not in content1

    # Index should have both entries with correct paths
    index_path = os.path.join(output_dir, "index.json")
    index = json.load(open(index_path))
    assert len(index) == 2
    assert index[0]["path"] == path1
    assert index[1]["path"] == path2
