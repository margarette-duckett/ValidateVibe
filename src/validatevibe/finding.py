from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    cwe: str
    file: str
    line: int
    code: str
    why: str
    fix: str
