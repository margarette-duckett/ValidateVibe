from pathlib import Path

from validatevibe.rules import injection

SAMPLES = Path(__file__).parent / "samples"


def run(folder, name):
    path = SAMPLES / folder / name
    return injection.check(str(path), path.read_text(encoding="utf-8"))


def test_flags_vulnerable_innerhtml():
    findings = run("vulnerable", "inner_html.js")
    assert [f.line for f in findings] == [4, 5, 6]


def test_ignores_safe_innerhtml():
    assert run("safe", "inner_html_safe.js") == []


def test_flags_vulnerable_eval_and_write():
    findings = run("vulnerable", "eval_write.js")
    assert [(f.rule_id, f.line) for f in findings] == [
        ("VV-INJ-002", 3),
        ("VV-INJ-002", 4),
        ("VV-INJ-003", 5),
        ("VV-INJ-003", 6),
        ("VV-INJ-003", 7),
    ]


def test_ignores_safe_eval_and_write():
    assert run("safe", "eval_write_safe.js") == []


def test_flags_vulnerable_sql():
    findings = run("vulnerable", "sql.js")
    assert [f.line for f in findings] == [3, 4, 5, 6, 7]
    assert {f.rule_id for f in findings} == {"VV-INJ-004"}


def test_ignores_safe_sql():
    assert run("safe", "sql_safe.js") == []
