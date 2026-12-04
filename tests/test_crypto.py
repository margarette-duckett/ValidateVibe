from pathlib import Path

from validatevibe.rules import crypto

SAMPLES = Path(__file__).parent / "samples"


def run(folder, name):
    path = SAMPLES / folder / name
    return crypto.check(str(path), path.read_text(encoding="utf-8"))


def test_flags_hardcoded_credentials():
    findings = run("vulnerable", "secrets.js")
    assert [(f.rule_id, f.line) for f in findings] == [
        ("VV-CRY-001", 1),
        ("VV-CRY-001", 2),
        ("VV-CRY-001", 3),
        ("VV-CRY-001", 5),
        ("VV-CRY-001", 6),
        ("VV-CRY-001", 8),
        ("VV-CRY-002", 9),
        ("VV-CRY-002", 10),
    ]


def test_ignores_safe_credentials():
    assert run("safe", "secrets_safe.js") == []


def test_secrets_are_redacted_in_output():
    findings = run("vulnerable", "secrets.js")
    assert "Zq8mV2xLp9TrW4nB" not in findings[0].code
    assert "Zq****" in findings[0].code


def test_flags_weak_crypto():
    findings = run("vulnerable", "weak_crypto.js")
    assert [(f.rule_id, f.line) for f in findings] == [
        ("VV-CRY-003", 1),
        ("VV-CRY-003", 2),
        ("VV-CRY-004", 3),
        ("VV-CRY-004", 4),
        ("VV-CRY-004", 5),
        ("VV-CRY-005", 6),
        ("VV-CRY-005", 7),
    ]


def test_ignores_safe_crypto():
    assert run("safe", "weak_crypto_safe.js") == []
