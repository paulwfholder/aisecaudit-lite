"""Heuristic source-text indicators; not validated vulnerabilities."""

PATTERNS = [
    # Unrestricted tool execution
    (r'(?i)(auto_execute|auto_approve|skip_approval|always_allow)\s*[:=]\s*(true|1|yes)',
     "critical", "Automatic tool-approval setting"),
    # File system access without bounds
    (r'(?i)(delete|rm\s+-rf|shutil\.rmtree|os\.remove)\s*\(',
     "high", "Filesystem deletion capability in agent tools"),
    # Shell execution
    (r'(?i)(subprocess\.(?:run|call|Popen|check_output)|os\.system|os\.popen|shell_exec|run_command)\s*\(',
     "high", "Shell execution call pattern"),
    # Network access without confirmation
    (r'(?i)(requests?\.(get|post|put|delete)|urllib|fetch|curl)\s*\(',
     "medium", "Network request call pattern"),
    # Eval/exec patterns
    (r'(?i)(eval|exec|compile)\s*\(.*\)',
     "critical", "Dynamic code execution (eval/exec)"),
    # No cost limits
    (r'(?i)(max_tokens|token_limit|cost_cap|budget_limit)\s*[:=]\s*(none|null|0|false)',
     "high", "Potential missing cost/token cap"),
]
