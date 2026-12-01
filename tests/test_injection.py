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
