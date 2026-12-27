"""Heuristic source-text indicators; not validated vulnerabilities."""
import re

PATTERNS = [
    # IP addresses in docs
    (r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
     "medium", "IP address in project file"),
    # Email addresses
    (r'[\w\.-]+@[\w\.-]+\.\w+',
     "medium", "Email address pattern"),
    # Internal URLs
    (r'(?i)(localhost|127\.0\.0\.1|0\.0\.0\.0|\.internal|\.local|staging|dev\.)\b',
     "low", "Internal hostname/URL reference"),
    # TODO with sensitive context
    (r'(?i)TODO.*?(?:fix|hack|workaround|vulnerab|unsafe|insecure|bypass|hardcode)',
     "medium", "TODO referencing security debt"),
    # Debug flags left on
    (r'(?i)(DEBUG|FLASK_DEBUG|DJANGO_DEBUG)\s*[:=]\s*(true|1|on)',
     "high", "Debug-enabled text pattern"),
    # Disabled TLS
    (r'(?i)(verify\s*[:=]\s*false|ssl_verify\s*[:=]\s*false|insecure_skip_verify|CURLOPT_SSL_VERIFYPEER\s*,\s*0)',
     "critical", "Disabled TLS-verification text pattern"),
    # Hardcoded passwords (weaker signals)
    (r'(?i)#+\s*(?:password|passwd|pwd)\s*[:=]\s*\S+',
     "high", "Commented-out password reference"),
    # Token in comments
    (r'(?i)#.*(?:token|key|secret|password).*[:=]\s*\S{8,}',
     "high", "Credential in comment"),
]


def scan(files):
    findings = []
    for fpath, content in files:
        for rule_number, (pattern, severity, desc) in enumerate(PATTERNS, 1):
            for match in re.finditer(pattern, content):
                # Skip common false positives
                if desc == "IP address in project file":
                    ip = match.group()
                    if ip.startswith(("127.", "0.", "255.")):
                        continue
                    # Skip version strings like Python 3.9.1
                    octets = ip.split(".")
                    if len(octets) == 4 and all(o.isdigit() and 0 <= int(o) <= 255 for o in octets):
                        pass  # keep it
                    else:
                        continue  # skip non-IP matches

                findings.append({
                    "file": str(fpath),
                    "line": content[:match.start()].count("\n") + 1,
                    "scanner": "doc_leaks",
                    "severity": severity,
                    "rule_id": f"doc_leaks-{rule_number:02d}",
                    "description": desc,
                })
    return findings
