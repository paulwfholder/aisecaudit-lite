"""Bounded local regex worker. Source text is data on stdin, not executable."""
import json
import re
import sys
from pathlib import Path

# -I excludes the caller's cwd and PYTHONPATH. Add only this installed/source package.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from aisecaudit_lite.scanners import prompt_injection, secrets, excessive_agency, doc_leaks

SCANNERS = (
    ("prompt_injection", prompt_injection.PATTERNS),
    ("secrets", secrets.PATTERNS),
    ("excessive_agency", excessive_agency.PATTERNS),
    ("doc_leaks", doc_leaks.PATTERNS),
)


def _valid_ip(value):
    if value.startswith(("127.", "0.", "255.")):
        return False
    octets = value.split(".")
    return len(octets) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in octets)


def scan_files(files, max_findings, max_lines, max_line_chars):
    rules = [
        (family, number, re.compile(pattern), severity, description)
        for family, patterns in SCANNERS
        for number, (pattern, severity, description) in enumerate(patterns, 1)
    ]
    findings = []
    stats = dict(lines_scanned=0, skipped_long_lines=0, line_limit_reached=False,
                 finding_limit_reached=False)
    for file_id, content in files:
        for line_number, line in enumerate(content.splitlines(), 1):
            if stats["lines_scanned"] >= max_lines:
                stats["line_limit_reached"] = True
                return findings, stats
            if len(line) > max_line_chars:
                stats["skipped_long_lines"] += 1
                continue
            stats["lines_scanned"] += 1
            for family, number, pattern, severity, description in rules:
                for match in pattern.finditer(line):
                    if family == "doc_leaks" and number == 1 and not _valid_ip(match.group()):
                        continue
                    if len(findings) == max_findings:
                        stats["finding_limit_reached"] = True
                        return findings, stats
                    findings.append({
                        "file": file_id, "line": line_number, "scanner": family,
                        "severity": severity, "description": description,
                        "rule_id": f"{family}-{number:02d}",
                    })
    return findings, stats


if __name__ == "__main__":
    request = json.load(sys.stdin)
    findings, coverage = scan_files(
        request["files"], request["max_findings"], request["max_lines"], request["max_line_chars"]
    )
    json.dump({"findings": findings, "coverage": coverage}, sys.stdout, ensure_ascii=True)
