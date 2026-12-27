"""Offline source-text triage; no scanned content is executed."""
import json
import os
import stat
import subprocess
import sys
from collections import Counter
from pathlib import Path

import click

from aisecaudit_lite import __version__
from aisecaudit_lite.framework_mapper import FRAMEWORKS, FrameworkMapper
from aisecaudit_lite.reporter import Reporter

MAX_FILE_BYTES = 1_000_000
MAX_FILES = 10_000
MAX_TOTAL_BYTES = 20_000_000
MAX_LINES = 100_000
MAX_LINE_CHARS = 4096
MAX_FINDINGS = 2000
MATCH_TIMEOUT_SECONDS = 5
EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java",
    ".yaml", ".yml", ".toml", ".json", ".md", ".txt", ".env",
    ".cfg", ".ini", ".sh", ".bash", ".ps1", ".dockerfile",
}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"}


def _reparse_or_symlink(path):
    try:
        info = path.lstat()
        return stat.S_ISLNK(info.st_mode) or bool(
            getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        )
    except OSError:
        return True


def _eligible(path):
    name = path.name.lower()
    return path.suffix.lower() in EXTENSIONS or name == "dockerfile" or name == ".env" or name.startswith(".env.")


def _collect_files(root, show_paths=False):
    """Collect bounded, UTF-8 regular files, using opaque IDs by default."""
    coverage = dict(files_scanned=0, bytes_scanned=0, unsupported=0, excluded_dirs=0,
                    skipped_links=0, oversized=0, read_errors=0, limit_reached=False)
    files = []

    if _reparse_or_symlink(root):
        coverage["skipped_links"] += 1
        return files, coverage

    def candidates():
        if root.is_file():
            yield root
        elif root.is_dir():
            def onerror(_):
                coverage["read_errors"] += 1

            for directory, dirs, names in os.walk(root, followlinks=False, onerror=onerror):
                parent = Path(directory)
                valid_dirs = []
                for name in sorted(dirs):
                    if name in SKIP_DIRS:
                        coverage["excluded_dirs"] += 1
                    elif _reparse_or_symlink(parent / name):
                        coverage["skipped_links"] += 1
                    else:
                        valid_dirs.append(name)
                dirs[:] = valid_dirs
                for name in sorted(names):
                    yield parent / name
        else:
            coverage["read_errors"] += 1

    for path in candidates():
        if _reparse_or_symlink(path):
            coverage["skipped_links"] += 1
            continue
        if not _eligible(path):
            coverage["unsupported"] += 1
            continue
        if coverage["files_scanned"] >= MAX_FILES:
            coverage["limit_reached"] = True
            break
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                coverage["read_errors"] += 1
                continue
            if info.st_size > MAX_FILE_BYTES:
                coverage["oversized"] += 1
                continue
            if coverage["bytes_scanned"] + info.st_size > MAX_TOTAL_BYTES:
                coverage["limit_reached"] = True
                break
            # Recheck before reading; never execute scanned text. Not a hardened sandbox
            # against concurrent filesystem mutations.
            if _reparse_or_symlink(path):
                coverage["skipped_links"] += 1
                continue
            with path.open("rb") as source:
                data = source.read(MAX_FILE_BYTES + 1)
            if len(data) > MAX_FILE_BYTES:
                coverage["oversized"] += 1
                continue
            if coverage["bytes_scanned"] + len(data) > MAX_TOTAL_BYTES:
                coverage["limit_reached"] = True
                break
            content = data.decode("utf-8-sig", errors="strict")
            if "\x00" in content:
                raise ValueError("non-text content")
        except (OSError, UnicodeError, ValueError):
            coverage["read_errors"] += 1
            continue
        coverage["files_scanned"] += 1
        coverage["bytes_scanned"] += len(data)
        file_id = f"file-{coverage['files_scanned']:05d}"
        if show_paths:
            relative = path.name if root.is_file() else path.relative_to(root).as_posix()
            # Escape control characters before terminal output.
            file_id = relative.encode("unicode_escape").decode("ascii")
        files.append((file_id, content))
    return files, coverage


def _build_report(files, coverage, frameworks):
    findings = []
    coverage.update(lines_scanned=0, skipped_long_lines=0, line_limit_reached=False,
                    finding_limit_reached=False, match_timeout=False, match_error=False)
    if files:
        # Bound the regex phase in a separate local process. Only text and opaque
        # IDs travel via stdin; neither source filenames nor commands are executed.
        request = json.dumps({"files": files, "max_findings": MAX_FINDINGS,
                              "max_lines": MAX_LINES, "max_line_chars": MAX_LINE_CHARS},
                             ensure_ascii=True).encode("ascii")
        try:
            result = subprocess.run(
                [sys.executable, "-I", str(Path(__file__).with_name("scan_engine.py").resolve())],
                input=request, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=MATCH_TIMEOUT_SECONDS, check=True
            )
            response = json.loads(result.stdout)
            findings = response["findings"]
            coverage.update(response["coverage"])
        except subprocess.TimeoutExpired:
            coverage["match_timeout"] = True
        except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError):
            coverage["match_error"] = True

    # Defense in depth: allowlist only generated descriptions/locations. No snippets,
    # source text, raw credentials, or absolute source paths enter either report.
    keys = ("file", "line", "scanner", "severity", "description", "rule_id")
    safe = [{key: finding[key] for key in keys} for finding in findings]
    safe = FrameworkMapper().map(safe, list(frameworks))
    safe.sort(key=lambda f: (f["file"], f["line"], f["scanner"], f["description"]))
    counts = Counter(f["severity"] for f in safe)
    incomplete = any(coverage[key] for key in ("skipped_links", "oversized", "read_errors", "limit_reached",
                                             "skipped_long_lines", "line_limit_reached", "finding_limit_reached",
                                             "match_timeout", "match_error"))
    status = "incomplete" if incomplete else (
        "complete_for_supported_scope" if coverage["files_scanned"] else "no_eligible_files"
    )
    return {
        "schema_version": 1,
        "tool_version": __version__,
        "status": status,
        "coverage": coverage,
        "frameworks": {key: {"name": FRAMEWORKS[key]["name"], "version": FRAMEWORKS[key]["version"]}
                       for key in frameworks},
        "counts": {"total": len(safe), **{key: counts[key] for key in ("critical", "high", "medium", "low")}},
        "findings": safe,
    }


@click.group()
@click.version_option(__version__, prog_name="aisecaudit")
def main():
    """AISecAudit Lite: local static triage, not a penetration test."""


@main.command()
@click.argument("target", type=click.Path(path_type=Path))
@click.option("--output", "-o", type=click.Path(path_type=Path), help="Write a new JSON report (never overwrite).")
@click.option("--json", "json_stdout", is_flag=True, help="Emit only the JSON report to stdout.")
@click.option("--show-paths", is_flag=True, help="Include escaped relative filenames (may be sensitive).")
@click.option("--framework", "-f", multiple=True, type=click.Choice(list(FRAMEWORKS)), default=("owasp",),
              help="Indicative versioned framework reference.")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low"]), default="critical",
              help="Threshold for exit 1 when scan coverage is complete.")
def scan(target, output, json_stdout, show_paths, framework, fail_on):
    """Inspect authorized local text files only; never contact or execute a target."""
    files, coverage = _collect_files(target, show_paths)
    report = _build_report(files, coverage, tuple(dict.fromkeys(framework)))
    payload = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
    if output:
        try:
            with output.open("x", encoding="utf-8") as destination:
                destination.write(payload)
        except OSError:
            click.echo("Could not create a new report file; existing files are never overwritten.", err=True)
            raise click.exceptions.Exit(2)

    click.echo(payload, nl=False) if json_stdout else click.echo(Reporter().render(report))
    if report["status"] != "complete_for_supported_scope":
        raise click.exceptions.Exit(2)
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    if any(severity_order[f["severity"]] <= severity_order[fail_on] for f in report["findings"]):
        raise click.exceptions.Exit(1)


@main.command()
def frameworks():
    """List versioned, indicative framework references."""
    for fw in FRAMEWORKS.values():
        click.echo(f"{fw['name']} ({fw['version']}) - {fw['url']}")
    click.echo("Category references are indicative, not proof of compliance.")


if __name__ == "__main__":
    main()
