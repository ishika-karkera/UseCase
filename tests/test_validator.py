# tests/test_validator.py
from detectgen import validator

POSITIVE_QUERIES = [
    "stream=firewall where (srctype='PRIVATE' or whitelist='InternalIP') and not "
    "(left(dstip,3) between 224 and 239) and action='PACKET_ALLOWED' and dstip is not null "
    "and srcip is not null | duration 1h | select srcip, dstip, count(*) as PassedCount "
    "| groupby srcip, dstip | having PassedCount > 20000",

    "stream=authentication where action='LOGIN' | duration 15m | select srcip, system, "
    "count_if(status='FAILED') as failcount, count_if(status='PASSED') as passcount "
    "| groupby srcip, system | having failcount >= 50 and failcount >= passcount * 5",

    "stream=authentication where action='LOGIN' and status='PASSED' | select user, system, "
    "distinct_count(srcip) as CntSrcIP | groupby user, system | having CntSrcIP > 3",

    "stream=firewall | groupby dstip | select dstip, percentage_of(dstport==23), "
    "ratio_of(dstport==23) | having percentage_of_col1 > 0",
]


def test_pipe_inside_quoted_literal_is_not_a_stage_separator():
    issues = validator.validate_query(
        "stream=dns where rlike(query, '(evil|bad)\\.com') | select srcip"
    )
    assert issues == []


def test_double_quoted_literal_with_pipe_and_parens_is_not_flagged():
    issues = validator.validate_query(
        'stream=dns where rlike(query, "(evil|bad)(") | select srcip'
    )
    assert issues == []


def test_escaped_quote_inside_literal_is_not_unbalanced():
    issues = validator.validate_query(
        "stream=process where cmdline='it\\'s fine' | select host"
    )
    assert issues == []


def test_positive_examples_have_no_issues():
    for query in POSITIVE_QUERIES:
        assert validator.validate_query(query) == []


def test_missing_stream_is_flagged():
    issues = validator.validate_query("where dstport=22 | select dstip")
    assert any("must start with" in issue for issue in issues)


def test_having_without_groupby_is_flagged():
    issues = validator.validate_query(
        "stream=firewall where dstport=22 | select dstip, count(*) as cnt | having cnt > 10"
    )
    assert any("having" in issue.lower() and "groupby" in issue.lower() for issue in issues)


def test_unknown_stage_is_flagged():
    issues = validator.validate_query("stream=firewall | foobar dstip")
    assert any("foobar" in issue for issue in issues)


def test_unbalanced_quotes_are_flagged():
    issues = validator.validate_query("stream=firewall where dstip='10.0.0.1 | select dstip")
    assert any("quote" in issue.lower() for issue in issues)


def test_legacy_style_positive_example():
    issues = validator.validate_query(
        "_fetch * from event where $Stream=SIGNALS group count_unique $SuspectHost limit 100"
    )
    assert issues == []


def test_legacy_style_missing_fetch_is_flagged():
    issues = validator.validate_query("_sort by srcip ASC >> _limit 10")
    assert any("_fetch" in issue for issue in issues)
