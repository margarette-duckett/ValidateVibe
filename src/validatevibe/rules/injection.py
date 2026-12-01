import re

from validatevibe.finding import Finding

RULE_ID = "VV-INJ-001"

# Matches:  something.innerHTML = value   (and +=), but not == or ===
INNER_HTML = re.compile(r"\.innerHTML\s*\+?=(?!=)\s*(?P<value>.+)")

# A value that is only fixed text: "text", 'text', or `text` with no ${...}
SAFE_LITERAL = re.compile(r"""^(?:"[^"]*"|'[^']*'|`[^`$]*`)\s*;?\s*(?://.*)?$""")


def check(path, text):
    findings = []
    for number, line in enumerate(text.splitlines(), start=1):
        if line.strip().startswith("//"):
            continue

        match = INNER_HTML.search(line)
        if not match:
            continue

        if SAFE_LITERAL.match(match.group("value").strip()):
            continue

        findings.append(
            Finding(
                rule_id=RULE_ID,
                title="innerHTML assigned a non-constant value",
                severity="high",
                cwe="CWE-79",
                file=path,
                line=number,
                code=line.strip(),
                why="If any part of this value comes from a user, an attacker can inject script (cross-site scripting).",
                fix="Use textContent for plain text, or sanitize the HTML (for example with DOMPurify) first.",
            )
        )
    return findings
