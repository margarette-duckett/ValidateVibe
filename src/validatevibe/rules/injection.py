import re

from validatevibe.dataflow import resolve
from validatevibe.finding import Finding

# Fixed text only: "text", 'text', or `text` with no ${...} inside
STRING = r"""(?:"[^"]*"|'[^']*'|`[^`$]*`)"""

# For assignments:  x.innerHTML = "<p>Hello</p>";
FIXED_ASSIGNMENT = re.compile(rf"^{STRING}\s*;?\s*(?://.*)?$")

# For function calls:  eval("1 + 1");  (the argument is a fixed string, then the closing paren)
FIXED_ARGUMENT = re.compile(rf"^{STRING}\s*\)")

# Function() accepts zero or more literal arguments; the last is the body.
FIXED_FUNCTION_ARGUMENTS = re.compile(rf"^(?:{STRING}\s*(?:,\s*{STRING}\s*)*)?\)")

# SQLite methods are generic names; restrict these to common DB receivers.
# Keep the original database methods and reuse this prefix for both SQL checks.
SQL_CALL = (
    r"(?:\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)"
    r"|(?<![\w$])(?:db|database|sqliteDb|sqlite)\s*\.\s*(?:get|all|run|exec))\s*\(\s*"
)
SQL_VERB = r"\b(?:select|insert|update|delete|drop)\b"

# "SELECT ... " +    or    'SELECT ... ' +
SQL_CONCAT = (
    r'(?:"(?=[^"]*'
    + SQL_VERB
    + r')[^"]*"|'
    + r"'(?=[^']*"
    + SQL_VERB
    + r")[^']*')\s*\+"
)

# `SELECT ... ${...}`
SQL_TEMPLATE = r"`(?=[^`]*" + SQL_VERB + r")[^`]*\$\{"

SQL_DYNAMIC = re.compile(
    SQL_CALL + "(?:" + SQL_CONCAT + "|" + SQL_TEMPLATE + ")", re.IGNORECASE
)

CHECKS = [
    {
        "rule_id": "VV-INJ-001",
        "pattern": re.compile(r"\.innerHTML\s*\+?=(?!=)\s*(?P<value>.+)"),
        "fixed": FIXED_ASSIGNMENT,
        "title": "innerHTML assigned a non-constant value",
        "severity": "high",
        "cwe": "CWE-79",
        "why": "If any part of this value comes from a user, an attacker can inject script (cross-site scripting).",
        "fix": "Use textContent for plain text. If you must render HTML, sanitize it with a maintained library such as DOMPurify and review its configuration.",
    },
    {
        "rule_id": "VV-INJ-002",
        "pattern": re.compile(r"(?<![\w$.])eval\s*\((?P<value>.*)"),
        "fixed": FIXED_ARGUMENT,
        "title": "eval() called with a non-constant value",
        "severity": "high",
        "cwe": "CWE-95",
        "why": "eval runs text as code. If any part of it comes from a user, the attacker controls your program.",
        "fix": "Avoid eval. Parse data with JSON.parse, or use a lookup table of allowed actions instead of running strings.",
    },
    {
        "rule_id": "VV-INJ-002",
        "pattern": re.compile(r"(?<![\w$.])Function\s*\((?P<value>.*)"),
        "fixed": FIXED_FUNCTION_ARGUMENTS,
        "title": "Function() called with a non-constant value",
        "severity": "high",
        "cwe": "CWE-95",
        "why": "Function constructs executable JavaScript from strings. Dynamic input can change the code that runs.",
        "fix": "Avoid dynamic code execution. For calculations, use a restricted mathematical expression parser; for other tasks, use explicit functions or parse data with JSON.parse.",
    },
    {
        "rule_id": "VV-INJ-003",
        "pattern": re.compile(r"\bdocument\.write(?:ln)?\s*\((?P<value>.*)"),
        "fixed": FIXED_ARGUMENT,
        "title": "document.write called with a non-constant value",
        "severity": "high",
        "cwe": "CWE-79",
        "why": "document.write inserts raw HTML. If any part of it comes from a user, an attacker can inject script.",
        "fix": "Build elements with createElement and set textContent, or append sanitized HTML to a container.",
    },
    {
        "rule_id": "VV-INJ-004",
        "pattern": SQL_DYNAMIC,
        "fixed": None,
        "title": "SQL query built from a string with variables",
        "severity": "high",
        "cwe": "CWE-89",
        "why": "Building SQL by joining strings lets user input change the meaning of the query (SQL injection).",
        "fix": "Use parameterized queries: pass the SQL with ? or $1 placeholders and give the values as a separate argument.",
    },
]

# db.query(sql)  where the argument is a bare variable, not a string
SQL_CALL_WITH_VARIABLE = re.compile(
    SQL_CALL + r"(?P<name>[A-Za-z_$][\w$]*)\s*[,)]", re.IGNORECASE
)


def indirect_sql_findings(path, lines):
    findings = []
    for index, line in enumerate(lines):
        if line.strip().startswith("//"):
            continue
        match = SQL_CALL_WITH_VARIABLE.search(line)
        if not match:
            continue

        name = match.group("name")
        resolved = resolve(lines, index, name)
        if not resolved:
            continue

        expr, origin = resolved
        # Reuse the existing SQL pattern on the value the variable holds
        if SQL_DYNAMIC.search(".query(" + expr):
            findings.append(
                Finding(
                    rule_id="VV-INJ-004",
                    title="SQL query built from a string with variables",
                    severity="high",
                    cwe="CWE-89",
                    file=path,
                    line=index + 1,
                    code=line.strip(),
                    why=f"The query in '{name}' is built by joining strings on line {origin}, so user input can change its meaning (SQL injection).",
                    fix="Use parameterized queries: pass the SQL with ? or $1 placeholders and give the values as a separate argument.",
                )
            )
    return findings


def check(path, text):
    findings = []
    lines = text.splitlines()
    for number, line in enumerate(lines, start=1):
        if line.strip().startswith("//"):
            continue

        for c in CHECKS:
            match = c["pattern"].search(line)
            if not match:
                continue
            if c["fixed"] and c["fixed"].match(match.group("value").strip()):
                continue

            findings.append(
                Finding(
                    rule_id=c["rule_id"],
                    title=c["title"],
                    severity=c["severity"],
                    cwe=c["cwe"],
                    file=path,
                    line=number,
                    code=line.strip(),
                    why=c["why"],
                    fix=c["fix"],
                )
            )

    findings.extend(indirect_sql_findings(path, lines))
    findings.sort(key=lambda f: f.line)
    return findings
