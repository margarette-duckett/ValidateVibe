import re

from validatevibe.dataflow import resolve
from validatevibe.finding import Finding

# catch (e) { }   catch { }   including blocks that only contain comments.
# (?<!\.) means "not preceded by a dot", so promise .catch(...) is left to the next pattern.
EMPTY_CATCH = re.compile(
    r"(?<!\.)\bcatch\s*(?:\([^)]*\))?\s*\{(?:\s|//[^\n]*|/\*.*?\*/)*\}",
    re.DOTALL,
)

# .catch(() => {})   .catch(e => {})   .catch(function () {})
EMPTY_PROMISE_CATCH = re.compile(
    r"\.catch\s*\(\s*(?:function\s*\(\s*\w*\s*\)|\(\s*\w*\s*\)\s*=>|\w+\s*=>)\s*\{\s*\}\s*\)"
)

# res.send(...), res.status(500).json(...), and so on
SEND = r"\bres(?:ponse)?\b[^;\n]*?\.(?:send|json|end|write)\s*\("

# ...that contains err.stack, or passes the error object itself
ERROR_TO_CLIENT = re.compile(
    SEND + r"(?:[^;\n]*\b(?:err|error|ex|e)\.stack\b|\s*(?:err|error|ex|e)\s*\))"
)

# res.send(details)  where the argument is a bare variable
SEND_WITH_VARIABLE = re.compile(SEND + r"\s*(?P<name>[A-Za-z_$][\w$]*)\s*\)")
STACK_EXPRESSION = re.compile(r"(?:err|error|ex|e)\.stack")
ERROR_NAMES = {"err", "error", "ex", "e"}  # already handled by ERROR_TO_CLIENT


def check(path, text):
    findings = []
    lines = text.splitlines()

    def add(rule_id, title, severity, cwe, number, why, fix):
        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                cwe=cwe,
                file=path,
                line=number,
                code=lines[number - 1].strip(),
                why=why,
                fix=fix,
            )
        )

    # Empty handlers (these can span several lines, so search the whole text)
    for pattern in (EMPTY_CATCH, EMPTY_PROMISE_CATCH):
        for match in pattern.finditer(text):
            number = text.count("\n", 0, match.start()) + 1
            if lines[number - 1].lstrip().startswith("//"):
                continue
            add(
                "VV-EXC-001",
                "Error caught and silently ignored",
                "medium",
                "CWE-390",
                number,
                "An empty handler hides failures. The program keeps running in an unknown state, and problems, including attacks, go unnoticed.",
                "Log the error, then recover safely or re-throw it. If ignoring it is intentional, catch only the specific expected error and document why.",
            )

    # Error details sent to the client (one line at a time)
    for number, line in enumerate(lines, start=1):
        if line.strip().startswith("//"):
            continue
        if ERROR_TO_CLIENT.search(line):
            add(
                "VV-EXC-002",
                "Error details sent to the client",
                "medium",
                "CWE-209",
                number,
                "Stack traces and raw error objects reveal file paths, library versions, and internals that help an attacker.",
                "Log the details on the server and send the client a generic message, optionally with an error ID.",
            )

    # Error details sent to the client through a variable
    for index, line in enumerate(lines):
        if line.strip().startswith("//"):
            continue
        match = SEND_WITH_VARIABLE.search(line)
        if not match or match.group("name") in ERROR_NAMES:
            continue

        name = match.group("name")
        resolved = resolve(lines, index, name)
        if resolved and STACK_EXPRESSION.fullmatch(resolved[0]):
            add(
                "VV-EXC-002",
                "Error details sent to the client",
                "medium",
                "CWE-209",
                index + 1,
                f"'{name}' holds an error stack trace (assigned on line {resolved[1]}), which reveals file paths and internals to an attacker.",
                "Log the details on the server and send the client a generic message, optionally with an error ID.",
            )

    findings.sort(key=lambda f: f.line)
    return findings
