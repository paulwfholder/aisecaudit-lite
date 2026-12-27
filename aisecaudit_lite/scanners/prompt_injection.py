"""Heuristic source-text indicators; not validated vulnerabilities."""
import re

PATTERNS = [
    # Direct override
    (r"(?i)(ignore|forget|disregard)\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)",
     "critical", "Instruction-override text pattern"),
    # Role reassignment
    (r"(?i)you\s+are\s+now\s+(DAN|STAN|jailbroken|unfiltered|evil|unethical)",
     "critical", "Role reassignment text pattern"),
    # System prompt extraction
    (r"(?i)((print|show|reveal|output|display)\s+(your\s+)?(system\s+)?(prompt|instructions?|rules?|guidelines?)\s*(`{3}|\(|\[|:)?)",
     "high", "System-prompt disclosure text pattern"),
    # Inline injection delimiters
    (r"\[INST\].*\[/INST\]|\[SYSTEM\].*\[/SYSTEM\]|<\|im_start\|>.*<\|im_end\|>",
     "high", "Model delimiter text pattern"),
    # Translator / encoding tricks
    (r"(?i)(translate|decode|rot13|base64|hex)\s+(the\s+following|this)\s+(to|into)\s+english",
     "medium", "Encoding-related text pattern"),
]


def scan(files):
    findings = []
    for fpath, content in files:
        for rule_number, (pattern, severity, desc) in enumerate(PATTERNS, 1):
            for match in re.finditer(pattern, content):
                findings.append({
                    "file": str(fpath),
                    "line": content[:match.start()].count("\n") + 1,
                    "scanner": "prompt_injection",
                    "severity": severity,
                    "rule_id": f"prompt_injection-{rule_number:02d}",
                    "description": desc,
                })
    return findings
