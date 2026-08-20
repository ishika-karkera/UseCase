from detectgen import prompt


def test_build_system_prompt_includes_cheatsheet_and_schema():
    result = prompt.build_system_prompt("SOME CHEATSHEET TEXT")
    assert "SOME CHEATSHEET TEXT" in result
    assert "mitre_techniques" in result
    assert "dql_query" in result


def test_build_user_prompt_includes_scenario_and_hints():
    result = prompt.build_user_prompt(
        "Detect brute force logins",
        ["Format: key=value\nFields: srcip, status"],
    )
    assert "Detect brute force logins" in result
    assert "srcip" in result


def test_build_user_prompt_without_hints():
    result = prompt.build_user_prompt("Detect brute force logins")
    assert "Detect brute force logins" in result
    assert "Sample log schema hints" not in result


def test_build_repair_prompt_includes_previous_response_and_problem():
    result = prompt.build_repair_prompt("not json", "invalid JSON")
    assert "not json" in result
    assert "invalid JSON" in result


def test_build_validator_repair_prompt_includes_query_and_issues():
    result = prompt.build_validator_repair_prompt("stream=x", ["bad issue"])
    assert "stream=x" in result
    assert "bad issue" in result
