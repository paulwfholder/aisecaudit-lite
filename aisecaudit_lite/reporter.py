"""Privacy-preserving terminal report. Never render matched source text."""


class Reporter:
    def render(self, report):
        counts = report["counts"]
        lines = [
            "AISecAudit Lite - static triage",
            f"Scan status: {report['status']}",
            f"Files read: {report['coverage']['files_scanned']}",
            f"Findings: {counts['total']} (critical {counts['critical']}, high {counts['high']}, medium {counts['medium']}, low {counts['low']})",
        ]
        lines.append("Coverage counters: " + ", ".join(f"{key}={value}" for key, value in report["coverage"].items()))
        for finding in report["findings"]:
            lines.append(f"[{finding['severity'].upper()}] {finding['description']}")
            lines.append(f"  File: {finding['file']}:{finding['line']} | Rule: {finding['rule_id']}")
            for key, reference in finding["frameworks"].items():
                lines.append(f"  Reference ({key}): {reference}")
        if not report["findings"]:
            if report["status"] == "complete_for_supported_scope":
                lines.append("No matching patterns in inspected files; this does not establish security.")
            else:
                lines.append("No findings retained. Coverage is incomplete or empty; do not interpret as clean.")
        if report["status"] != "complete_for_supported_scope":
            lines.append("Coverage was incomplete or empty. Inspect coverage counters before relying on this result.")
        lines.append("Source snippets omitted. Findings are indicators requiring human validation.")
        return "\n".join(lines)
