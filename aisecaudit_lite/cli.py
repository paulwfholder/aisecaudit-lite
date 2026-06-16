"""CLI entry point — `aisecaudit scan <path>`."""
import sys
from pathlib import Path
import click
from aisecaudit_lite.scanners import prompt_injection, secrets, excessive_agency, doc_leaks
from aisecaudit_lite.framework_mapper import FrameworkMapper
from aisecaudit_lite.reporter import Reporter


@click.group()
def main():
    """AISecAudit Lite — AI agent security scanner."""
    pass


@main.command()
@click.argument("target", type=click.Path(exists=True))
@click.option("--output", "-o", help="Output file (json)")
@click.option("--framework", "-f", multiple=True, default=["owasp", "atlas", "agentic-asi"],
              help="Frameworks to map to (default: all three)")
def scan(target, output, framework):
    """Scan an AI agent project for security vulnerabilities."""
    target_path = Path(target)
    files = _collect_files(target_path)
    click.echo(f"Scanning {len(files)} files in {target_path}...")

    results = []
    for scanner in [prompt_injection, secrets, excessive_agency, doc_leaks]:
        results.extend(scanner.scan(files))

    mapper = FrameworkMapper()
    mapped = mapper.map(results, list(framework))

    reporter = Reporter()
    report = reporter.render(mapped)

    click.echo(report)

    if output:
        import json
        with open(output, "w") as f:
            json.dump(mapped, f, indent=2, default=str)
        click.echo(f"\nJSON saved to {output}")

    # Exit 1 if any critical findings
    criticals = [r for r in mapped if r.get("severity") == "critical"]
    if criticals:
        sys.exit(1)


@main.command()
def frameworks():
    """List supported security frameworks."""
    click.echo("""
Supported Frameworks:
  OWASP LLM Top 10 — Prompt injection, insecure output, training data poisoning
  MITRE ATLAS      — Adversarial Threat Landscape for AI Systems
  Agentic ASI Top 10 — Excessive agency, goal misalignment, chain exploitation
""")


def _collect_files(root: Path) -> list[tuple[Path, str]]:
    """Collect all source files, returning (path, content)."""
    extensions = {
        ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java",
        ".yaml", ".yml", ".toml", ".json", ".md", ".txt", ".env",
        ".cfg", ".ini", ".sh", ".bash", ".ps1", ".dockerfile",
    }
    skip_dirs = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"}

    files = []
    for fpath in root.rglob("*"):
        if any(s in fpath.parts for s in skip_dirs):
            continue
        if fpath.suffix.lower() not in extensions:
            continue
        if fpath.stat().st_size > 1_000_000:  # skip >1MB
            continue
        try:
            content = fpath.read_text(encoding="utf-8", errors="ignore")
            files.append((fpath, content))
        except Exception:
            continue
    return files
