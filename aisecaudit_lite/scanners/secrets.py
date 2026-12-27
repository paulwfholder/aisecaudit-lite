"""Heuristic source-text indicators; not validated vulnerabilities."""
import re

PATTERNS = [
    # API keys (generic)
    (r'(?i)(api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*["\']?[\w\-]{20,}["\']?',
     "critical", "Potential hardcoded API key"),
    # AWS keys
    (r'(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])',
     "critical", "Potential AWS access key ID"),
    # OpenAI keys
    (r'(?<![A-Za-z0-9])sk-[A-Za-z0-9]{20,}(?![A-Za-z0-9])',
     "critical", "Potential OpenAI API key"),
    # GitHub tokens
    (r'(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9])',
     "critical", "Potential GitHub token"),
    # Generic base64-looking secrets
    (r'(?i)(secret|token|password|passwd)\s*[:=]\s*["\']?[A-Za-z0-9+/=]{20,}["\']?',
     "high", "Potential secret in config"),
    # Private keys
    (r'-----BEGIN\s+(RSA|EC|DSA|OPENSSH)\s+PRIVATE\s+KEY-----',
     "critical", "Private-key header pattern"),
    # Connection strings
    (r'(?i)(mongodb|postgres|mysql|redis)://[^@\s]+@[^\s]+',
     "high", "Potential credential-bearing connection string"),
]


def scan(files):
    findings = []
    for fpath, content in files:
        for rule_number, (pattern, severity, desc) in enumerate(PATTERNS, 1):
            for match in re.finditer(pattern, content):
                findings.append({
                    "file": str(fpath),
                    "line": content[:match.start()].count("\n") + 1,
                    "scanner": "secrets",
                    "severity": severity,
                    "rule_id": f"secrets-{rule_number:02d}",
                    "description": desc,
                })
    return findings
