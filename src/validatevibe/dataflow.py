import re

# const x = ...;   let x = ...;   var x = ...;   x = ...;   (single line only)
ASSIGNMENT = re.compile(
    r"^\s*(?:(?:const|let|var)\s+)?(?P<name>[A-Za-z_$][\w$]*)\s*=(?!=)\s*(?P<expr>.+?)\s*;?\s*$"
)
IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*")

LOOKBACK = 40  # how many lines upward to search
MAX_CHAIN = 3  # how many "a = b" hops to follow


def resolve(lines, sink_index, name, _hops=0):
    """Return (expression, line_number) for the value `name` holds at the
    sink line, or None if it can't be determined."""
    if _hops > MAX_CHAIN:
        return None

    depth = 0  # brace depth relative to the sink; 0 means "same scope"
    first = max(sink_index - LOOKBACK, 0)
    for i in range(sink_index - 1, first - 1, -1):
        line = lines[i]
        if line.strip().startswith("//"):
            continue

        if depth == 0:
            match = ASSIGNMENT.match(line)
            if match and match.group("name") == name:
                expr = match.group("expr")
                if IDENTIFIER.fullmatch(expr):  # a = b: keep following
                    return resolve(lines, i, expr, _hops + 1)
                return expr, i + 1

        depth += line.count("}") - line.count("{")
        if depth < 0:  # stepped out into the enclosing block
            depth = 0
    return None
