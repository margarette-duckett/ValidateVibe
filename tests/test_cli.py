from pathlib import Path

from validatevibe.cli import main

SAMPLES = Path(__file__).parent / "samples"


def test_cli_reports_findings_from_every_rule(capsys):
    exit_code = main([str(SAMPLES / "vulnerable")])
    output = capsys.readouterr().out
    assert exit_code == 1
    assert "VV-INJ-001" in output
    assert "VV-CRY-001" in output
    assert "VV-EXC-001" in output


def test_cli_is_clean_on_safe_samples(capsys):
    exit_code = main([str(SAMPLES / "safe")])
    output = capsys.readouterr().out
    assert exit_code == 0
    assert "found 0 issue(s)" in output
