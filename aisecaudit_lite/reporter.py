"""Terminal reporter — pretty-prints scan results."""
from collections import Counter


class Reporter:
    """Colored terminal output for scan results."""

    SEVERITY_COLORS = {
        "critical": "\033[1;31m",  # bold red
        "high": "\033[31m",        # red
        "medium": "\033[33m",      # yellow
        "low": "\033[36m",         # cyan
    }
    RESET = "\033[0m"
    BOLD = "\033[1m"

    def render(self, findings: list[dict]) -> str:
        if not findings:
            return "\n✓ No findings. Your project looks clean."

        counts = Counter(f["severity"] for f in findings)
        lines = []
        lines.append(f"\n{'='*60}")
        lines.append(f"  AISecAudit Lite — Scan Results")
        lines.append(f"{'='*60}")
        lines.append(f"  Critical: {counts.get('critical', 0)}  "
                     f"High: {counts.get('high', 0)}  "
                     f"Medium: {counts.get('medium', 0)}  "
                     f"Low: {counts.get('low', 0)}")
        lines.append(f"{'='*60}\n")

        for f in findings:
            color = self.SEVERITY_COLORS.get(f["severity"], "")
            sev = f["severity"].upper()
            lines.append(
                f"{color}[{sev}]{self.RESET} "
                f"{self.BOLD}{f['description']}{self.RESET}"
            )
            lines.append(f"  File: {f['file']}:{f['line']}")
            if f.get("snippet"):
                lines.append(f"  Code: {f['snippet']}")
            if f.get("frameworks"):
                fw_strs = []
                for fw_key, fw_id in f["frameworks"].items():
                    fw_strs.append(f"{fw_key.upper()}: {fw_id}")
                lines.append(f"  Map:  {', '.join(fw_strs)}")
            lines.append("")

        lines.append(f"{'─'*60}")
        lines.append("Full AISecAudit platform: enterprise scans, AI red teaming, agentic")
        lines.append("security assessments, and Grounded Guardian managed defense.")
        lines.append("Contact via isitsafe.pro for engagement details.")
        lines.append(f"{'─'*60}")

        return "\n".join(lines)
