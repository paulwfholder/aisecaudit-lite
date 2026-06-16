"""Scanner: Excessive Agency (OWASP LLM08, Agentic ASI-05)."""
import re

PATTERNS = [
    # Unrestricted tool execution
    (r'(?i)(auto_execute|auto_approve|skip_approval|always_allow)\s*[:=]\s*(true|1|yes)',
     "critical", "Automatic tool execution without approval"),
    # File system access without bounds
    (r'(?i)(delete|rm\s+-rf|shutil\.rmtree|os\.remove)\s*\(',
     "high", "Filesystem deletion capability in agent tools"),
    # Shell execution
    (r'(?i)(subprocess\.|os\.system|os\.popen|shell_exec|run_command)\s*\(',
     "high", "Unrestricted shell execution"),
    # Network access without confirmation
    (r'(?i)(requests?\.(get|post|put|delete)|urllib|fetch|curl)\s*\(',
     "medium", "Network request without confirmation gate"),
    # Eval/exec patterns
    (r'(?i)(eval|exec|compile)\s*\(.*\)',
     "critical", "Dynamic code execution (eval/exec)"),
    # No cost limits
    (r'(?i)(max_tokens|token_limit|cost_cap|budget_limit)\s*[:=]\s*(none|null|0|false)',
     "high", "Missing cost/token cap"),
]


def scan(files):
    findings = []
    for fpath, content in files:
        for pattern, severity, desc in PATTERNS:
            for match in re.finditer(pattern, content):
                findings.append({
                    "file": str(fpath),
                    "line": content[:match.start()].count("\n") + 1,
                    "scanner": "excessive_agency",
                    "severity": severity,
                    "description": desc,
                    "snippet": match.group()[:120],
                })
    return findings
