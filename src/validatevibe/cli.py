import argparse
from pathlib import Path

from validatevibe.rules import crypto, exceptions, injection

SCAN_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".html", ".htm"}
SKIP_DIRS = {"node_modules", ".git", ".venv"}
RULES = [injection.check, crypto.check, exceptions.check]


def find_files(target):
    if target.is_file():
        return [target]
    files = []
    for path in sorted(target.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in SCAN_EXTENSIONS:
            continue
        if SKIP_DIRS & set(path.relative_to(target).parts):
            continue
        files.append(path)
    return files


def scan_file(path):
    text = path.read_text(encoding="utf-8", errors="replace")
    findings = []
    for rule in RULES:
        findings.extend(rule(str(path), text))
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="validatevibe", description="Scan web code for security problems."
    )
    parser.add_argument("path", help="file or folder to scan")
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.exists():
        print(f"Path not found: {target}")
        return 2

    files = find_files(target)
    total = 0
    for path in files:
        for f in scan_file(path):
            total += 1
            print(
                f"{f.file}:{f.line}  [{f.severity.upper()}] {f.rule_id} {f.title} ({f.cwe})"
            )
            print(f"    code: {f.code}")
            print(f"    why:  {f.why}")
            print(f"    fix:  {f.fix}")
            print()

    print(f"Scanned {len(files)} file(s), found {total} issue(s).")
    return 1 if total else 0
