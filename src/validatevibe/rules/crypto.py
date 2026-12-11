import re

from validatevibe.finding import Finding

# ---------- Check: hardcoded credentials ----------

# Words that suggest a variable or property holds a secret
NAME_WORDS = (
    r"(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|private[_-]?key|access[_-]?key)"
)

# Matches:  name = "value"   name: "value"   "name": "value"   obj.name = "value"
ASSIGNMENT = re.compile(
    rf"""(?P<name>[\w$]*{NAME_WORDS}[\w$]*)["']?\s*[:=](?!=)\s*(?P<quote>['"`])(?P<value>[^'"`\r\n]{{8,}})(?P=quote)""",
    re.IGNORECASE,
)

# A literal first argument to a known password hashing API is a credential
# even if the assignment target is named hash or the password is short.
HASH_PASSWORD = re.compile(
    r"(?<![\w$])(?:bcrypt(?:js)?\s*\.\s*hash(?:Sync)?|argon2\s*\.\s*hash)"
    r"\s*\(\s*(?P<quote>['\"`])(?P<value>(?:\\[^\r\n]|(?!(?P=quote))[^\\\r\n])*)(?P=quote)\s*(?=[,)])"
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


def redact_hash_passwords(line):
    for match in reversed(list(HASH_PASSWORD.finditer(line))):
        if match.group("quote") == "`" and "${" in match.group("value"):
            continue
        start, end = match.span("value")
        line = line[:start] + "****" + line[end:]
    return line


def credential_findings(path, number, line):
    findings = []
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
                code=redact(redact_hash_passwords(line).strip(), value),
                why=(
                    "This looks like a placeholder, but if it is ever replaced with a real value in code it will be exposed."
                    if placeholder
                    else "Credentials stored in source code are visible to anyone with the code, including its version history."
                ),
                fix="Load the value from an environment variable or a secrets manager. If a real secret was committed, rotate it first, then remove it.",
            )
        )
    for match in HASH_PASSWORD.finditer(line):
        value = match.group("value")
        if match.group("quote") == "`" and "${" in value:
            continue  # interpolated template, not a fixed password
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
                code=redact_hash_passwords(line).strip(),
                why="A fixed password is passed directly to a password hashing function. Hashing protects the stored hash, not the plaintext value embedded in source code.",
                fix="Load the password from an environment variable or a secrets manager, or require secure administrator setup. Rotate any real exposed password.",
            )
        )
    return findings


# ---------- Checks: weak randomness, weak hashing, disabled TLS ----------

# Math.random only matters when the line is about something security-related
SECURITY_CONTEXT = re.compile(
    r"token|session|secret|passw|nonce|csrf|salt", re.IGNORECASE
)

LINE_CHECKS = [
    {
        "rule_id": "VV-CRY-003",
        "pattern": re.compile(r"\bMath\.random\s*\("),
        "context": SECURITY_CONTEXT,
        "title": "Math.random() used for a security value",
        "severity": "medium",
        "cwe": "CWE-338",
        "why": "Math.random is predictable, so tokens or IDs built from it can be guessed by an attacker.",
        "fix": "Use crypto.randomBytes or crypto.randomUUID (Node), or crypto.getRandomValues (browser).",
    },
    {
        "rule_id": "VV-CRY-004",
        "pattern": re.compile(
            r"""createHash\s*\(\s*["'](?:md5|sha-?1)["']|CryptoJS\.(?:MD5|SHA1)\s*\(|digest\s*\(\s*["']SHA-1["']""",
            re.IGNORECASE,
        ),
        "context": None,
        "title": "Weak hash algorithm (MD5 or SHA-1)",
        "severity": "medium",
        "cwe": "CWE-327",
        "why": "MD5 and SHA-1 are broken for security use, and both are far too fast for storing passwords.",
        "fix": "Use SHA-256 or stronger for integrity. For passwords, use bcrypt, scrypt, or Argon2.",
    },
    {
        "rule_id": "VV-CRY-005",
        "pattern": re.compile(
            r"""rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0""",
        ),
        "context": None,
        "title": "TLS certificate validation disabled",
        "severity": "high",
        "cwe": "CWE-295",
        "why": "Without certificate validation, an attacker on the network can intercept or alter encrypted connections.",
        "fix": "Remove the setting. If you use a private certificate authority, add it to the trusted certificates instead.",
    },
]


def line_check_findings(path, number, line):
    findings = []
    for c in LINE_CHECKS:
        if not c["pattern"].search(line):
            continue
        if c["context"] and not c["context"].search(line):
            continue
        findings.append(
            Finding(
                rule_id=c["rule_id"],
                title=c["title"],
                severity=c["severity"],
                cwe=c["cwe"],
                file=path,
                line=number,
                code=redact_hash_passwords(line).strip(),
                why=c["why"],
                fix=c["fix"],
            )
        )
    return findings


def check(path, text):
    findings = []
    for number, line in enumerate(text.splitlines(), start=1):
        if line.strip().startswith("//"):
            continue
        findings.extend(credential_findings(path, number, line))
        findings.extend(line_check_findings(path, number, line))
    return findings
