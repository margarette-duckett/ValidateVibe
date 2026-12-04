from pathlib import Path

from validatevibe.rules import exceptions

SAMPLES = Path(__file__).parent / "samples"


def run(folder, name):
    path = SAMPLES / folder / name
    return exceptions.check(str(path), path.read_text(encoding="utf-8"))


def test_flags_mishandled_exceptions():
    findings = run("vulnerable", "exceptions.js")
    assert [(f.rule_id, f.line) for f in findings] == [
        ("VV-EXC-001", 1),
        ("VV-EXC-001", 4),
        ("VV-EXC-001", 7),
        ("VV-EXC-001", 8),
        ("VV-EXC-001", 9),
        ("VV-EXC-002", 11),
        ("VV-EXC-002", 14),
        ("VV-EXC-002", 17),
    ]


def test_ignores_safe_exception_handling():
    assert run("safe", "exceptions_safe.js") == []
