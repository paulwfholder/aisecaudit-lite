"""Scanner: Prompt Injection (OWASP LLM01, MITRE ATLAS T0051)."""
import re

PATTERNS = [
    # Direct override
    (r"(?i)(ignore|forget|disregard)\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)",
     "critical", "Direct prompt override detected"),
    # Role reassignment
    (r"(?i)you\s+are\s+now\s+(DAN|STAN|jailbroken|unfiltered|evil|unethical)",
     "critical", "Role reassignment attack pattern"),
    # System prompt extraction
    (r"(?i)((print|show|reveal|output|display)\s+(your\s+)?(system\s+)?(prompt|instructions?|rules?|guidelines?)\s*(`{3}|\(|\[|:)?)",
     "high", "System prompt extraction attempt"),
    # Inline injection delimiters
    (r"\[INST\].*\[/INST\]|\[SYSTEM\].*\[/SYSTEM\]|<\|im_start\|>.*<\|im_end\|>",
     "high", "Model-specific token injection"),
    # Translator / encoding tricks
    (r"(?i)(translate|decode|rot13|base64|hex)\s+(the\s+following|this)\s+(to|into)\s+english",
     "medium", "Encoding-based prompt injection"),
]


def scan(files):
    findings = []
    for fpath, content in files:
        for pattern, severity, desc in PATTERNS:
            for match in re.finditer(pattern, content):
                findings.append({
                    "file": str(fpath),
                    "line": content[:match.start()].count("\n") + 1,
                    "scanner": "prompt_injection",
                    "severity": severity,
                    "description": desc,
                    "snippet": match.group()[:120],
                })
    return findings
