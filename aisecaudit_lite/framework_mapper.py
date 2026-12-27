"""Versioned, indicative category references, not a compliance mapping."""

FRAMEWORKS = {
    "owasp": {
        "name": "OWASP Top 10 for LLM Applications 2026",
        "version": "2026",
        "url": "https://genai.owasp.org/",
        "mapping": {
            "prompt_injection": "LLM01:2026 Prompt Injection",
            "secrets": "LLM02:2026 Sensitive Information Disclosure",
            "excessive_agency": "LLM03:2026 Excessive Agency",
            "doc_leaks": "LLM02:2026 Sensitive Information Disclosure",
        },
    },
}


class FrameworkMapper:
    """Add risk-area references; a match never proves a control violation."""

    def map(self, findings, frameworks):
        return [
            {
                **finding,
                "frameworks": {
                    key: FRAMEWORKS[key]["mapping"][finding["scanner"]]
                    for key in frameworks
                    if key in FRAMEWORKS and finding["scanner"] in FRAMEWORKS[key]["mapping"]
                },
            }
            for finding in findings
        ]
