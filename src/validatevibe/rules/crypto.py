import re

from validatevibe.finding import Finding

# Words that suggest a variable or property holds a secret
NAME_WORDS = (
    r"(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|private[_-]?key|access[_-]?key)"
)

# Matches:  name = "value"   name: "value"   "name": "value"   obj.name = "value"
ASSIGNMENT = re.compile(
    rf"""(?P<name>[\w$]*{NAME_WORDS}[\w$]*)["']?\s*[:=](?!=)\s*(?P<quote>['"`])(?P<value>[^'"`\r\n]{{8,}})(?P=quote)""",
    re.IGNORECASE,
)

# Names ending in these words usually hold UI text or settings, not secrets
SKIP_NAME_SUFFIX = re.compile(
    r"(?:label|placeholder|hint|message|text|regex|pattern|type|field|error|title)$",
    re.IGNORECASE,
)

# Values that look like a template or example rather than a real secret
PLACEHOLDER = re.compile(
    r"change[_-]?me|example|sample|dummy|fake|placeholder|your[_-]|<.+>|x{4,}|\*{3,}|todo|test",
    re.IGNORECASE,
)

ENV_VAR_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")  # STRIPE_SECRET_KEY
DOTTED_KEY = re.compile(r"[a-z][a-z_]*(?:\.[a-z][a-z_]*)+")  # auth.token


def not_a_secret(value):
    if " " in value or "\t" in value:  # sentences and labels
        return True
    if "${" in value:  # a template, not a fixed value
        return True
    if ENV_VAR_NAME.fullmatch(value) or DOTTED_KEY.fullmatch(value):
        return True
    return False


def redact(line, value):
    return line.replace(value, value[:2] + "****")


def check(path, text):
    findings = []
    for number, line in enumerate(text.splitlines(), start=1):
        if line.strip().startswith("//"):
            continue

        for match in ASSIGNMENT.finditer(line):
            name = match.group("name")
            value = match.group("value")

            if SKIP_NAME_SUFFIX.search(name) or not_a_secret(value):
                continue

            placeholder = PLACEHOLDER.search(value) is not None
            findings.append(
                Finding(
                    rule_id="VV-CRY-002" if placeholder else "VV-CRY-001",
                    title=(
                        "Possible placeholder credential in source"
                        if placeholder
                        else "Hardcoded credential in source"
                    ),
                    severity="medium" if placeholder else "high",
                    cwe="CWE-798",
                    file=path,
                    line=number,
                    code=redact(line.strip(), value),
                    why=(
                        "This looks like a placeholder, but if it is ever replaced with a real value in code it will be exposed."
                        if placeholder
                        else "Credentials stored in source code are visible to anyone with the code, including its version history."
                    ),
                    fix="Load the value from an environment variable or a secrets manager. If a real secret was committed, rotate it first, then remove it.",
                )
            )
    return findings
