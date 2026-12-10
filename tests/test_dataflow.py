from pathlib import Path

from validatevibe.dataflow import resolve
from validatevibe.rules import exceptions, injection

SAMPLES = Path(__file__).parent / "samples"


def test_resolve_follows_a_chain():
    lines = ["const a = error.stack;", "const b = a;", "send(b);"]
    assert resolve(lines, 2, "b") == ("error.stack", 1)


def test_resolve_uses_nearest_assignment():
    lines = ['let q = "x" + y;', 'q = "SELECT 1";', "db.query(q);"]
    assert resolve(lines, 2, "q") == ('"SELECT 1"', 2)


def test_resolve_ignores_other_functions():
    lines = [
        "function a() {",
        '  const q = "x" + y;',
        "}",
        "function b(q) {",
        "  use(q);",
        "}",
    ]
    assert resolve(lines, 4, "q") is None


def scan(folder, name):
    path = SAMPLES / folder / name
    text = path.read_text(encoding="utf-8")
    return injection.check(str(path), text) + exceptions.check(str(path), text)


def test_flags_variable_based_sql_and_error_exposure():
    findings = scan("vulnerable", "dataflow.js")
    assert sorted((f.rule_id, f.line) for f in findings) == [
        ("VV-EXC-002", 13),
        ("VV-INJ-004", 3),
        ("VV-INJ-004", 7),
    ]


def test_ignores_safe_variable_use():
    assert scan("safe", "dataflow_safe.js") == []
