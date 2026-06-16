"""Map scanner findings to security frameworks."""
from typing import Optional

FRAMEWORKS = {
    "owasp": {
        "name": "OWASP LLM Top 10",
        "url": "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
        "mapping": {
            "prompt_injection": "LLM01: Prompt Injection",
            "secrets": "LLM06: Sensitive Information Disclosure",
            "excessive_agency": "LLM08: Excessive Agency",
            "doc_leaks": "LLM06: Sensitive Information Disclosure",
        },
    },
    "atlas": {
        "name": "MITRE ATLAS",
        "url": "https://atlas.mitre.org/",
        "mapping": {
            "prompt_injection": "T0051: LLM Prompt Injection",
            "secrets": "T0040: Acquire Public ML Artifacts",
            "excessive_agency": "T0057: LLM Plugin Compromise",
            "doc_leaks": "T0040: Acquire Public ML Artifacts",
        },
    },
    "agentic-asi": {
        "name": "Agentic ASI Top 10",
        "url": "https://agentic-asi.org/",
        "mapping": {
            "prompt_injection": "ASI-01: Prompt Manipulation",
            "secrets": "ASI-07: Credential & Secret Exposure",
            "excessive_agency": "ASI-05: Unbounded Autonomy",
            "doc_leaks": "ASI-03: Configuration & Documentation Exposure",
        },
    },
}


class FrameworkMapper:
    """Map raw findings to framework classifications."""

    def map(self, findings: list[dict], frameworks: list[str]) -> list[dict]:
        """Enrich findings with framework references."""
        result = []
        for f in findings:
            mapped = dict(f)
            mapped["frameworks"] = {}
            for fw_key in frameworks:
                fw = FRAMEWORKS.get(fw_key.lower())
                if not fw:
                    continue
                scanner_key = f.get("scanner", "")
                fw_id = fw["mapping"].get(scanner_key, "Unknown")
                mapped["frameworks"][fw_key] = fw_id
            result.append(mapped)
        return result
