"""Heuristic source-text indicators; not validated vulnerabilities."""

PATTERNS = [
    # IP addresses in docs
    (r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
     "medium", "IP address in project file"),
    # Email addresses
    (r'(?<![\w.\-])[\w.\-]+@[\w.\-]+\.\w+',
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
