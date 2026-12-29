# AISecAudit Lite

A local, evidence-first **static triage** CLI for AI agent source and configuration.
Four pattern scanners, Python 3.9+ and Click only. It never runs scanned files,
invokes an AI model, or sends code over the network. It is not a substitute for
threat modeling, authorization review, a penetration test, or runtime evaluation.

## Install and run

From a checkout:
    python -m venv .venv
    # Windows PowerShell: .venv\Scripts\Activate.ps1
    # Linux/macOS: source .venv/bin/activate
    python -m pip install .
    aisecaudit --version
    aisecaudit scan ./your-owned-project

Package publication on PyPI is not asserted. Install from this source checkout,
or build a wheel with standard Python packaging tools. Dependencies needed to
install may require network access; **scans themselves do not**.

## What it checks

| Pattern family | Example indicators | Review needed |
|---|---|---|
| Prompt injection | Instruction-like text, role changes, model delimiters | Reachability, trust boundary and behavior |
| Secret leakage | Credential-like strings, key headers, connection strings | Whether a secret is real, exposed or rotated |
| Excessive agency | Automatic approval, dynamic execution, broad tools, empty budget caps | Actual permissions and safeguards |
| Documentation/configuration exposure | Address patterns, debug or TLS flags, credential-like comments | Context: many matches are benign |

Matches are **heuristic signals**, not validated vulnerabilities or an assurance
of safety. No test coverage, recall, precision, production-readiness or percentage
value claims are implied. The default threshold is critical; the severity tags
are triage labels and do not represent CVSS or demonstrated exploit impact.

## Reports and automation

    aisecaudit scan ./your-owned-project --json
    aisecaudit scan ./your-owned-project --output report.json --fail-on high
    aisecaudit scan ./your-owned-project --show-paths
    aisecaudit frameworks

Default reports contain a versioned JSON schema, coverage counters, opaque file
IDs, line numbers, stable rule IDs, fixed pattern descriptions and indicative framework
references. Neither terminal nor JSON reports include matched source snippets or
credential values. Use `--show-paths` locally to resolve findings to escaped
relative filenames; names themselves may contain sensitive information, so do
not share such reports without review. Report output requires a new filename
and refuses to overwrite existing files.

| Exit | Meaning |
|---|---|
| 0 | Supported scan scope completed, no findings at the selected threshold |
| 1 | Supported scan scope completed, threshold met  |
| 2 | Incomplete scan, no eligible files, report creation error, or invalid CLI usage |

Skipped dependency/build directories and unsupported extensions are intentional
coverage exclusions; links/reparse points, files over 1 MB, unreadable/non-UTF-8
files and capacity exhaustion make the scan incomplete. Bounds: 10,000 eligible files, 20 MB of input, 100,000 inspected lines, 4,096 characters per line and 2,000 retained findings. Long lines are excluded and limit hits produce incomplete status. The regex matching worker has a five-second timeout; on timeout the report is incomplete with no worker findings committed. This deadline applies to matching, not filesystem discovery or input preparation. Patterns are evaluated per line; multiline dataflow is out of scope. The scan requires a stable, authorized directory:
this is not an OS sandbox against concurrent file replacement or hostile
filesystem behavior. It only evaluates supported text patterns; it cannot infer
tenant isolation, real permissions, model behavior, actual secret validity,
code dataflow or exploitability. Review excluded scope and errors yourself.

The category references use **OWASP LLM 2026**, specifically
[LLM01 Prompt Injection](https://genai.owasp.org/llm2026/llm012026-prompt-injection/),
[LLM02 Sensitive Information Disclosure](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/)
and [LLM03 Excessive Agency](https://genai.owasp.org/llm2026/llm032026-excessive-agency/).
These are broad relevance references, not compliance mappings. Prior unverified
ATLAS/ASI identifiers were removed pending a defensible rule-level mapping.

## Test

    python -m unittest discover -s tests -v

Tests use synthetic, non-executed text fixtures and verify scanner signals,
redaction, benign examples and hard negatives, coverage limits, output
contract and exit codes. This is a regression suite, not a security benchmark.

## Releases

0.2.0 repairs source packaging, removes raw snippets, defaults to opaque file
IDs, documents four real scanners, adds bounded collection and explicit
incomplete status, adds versioned JSON and threshold control, and uses verified
OWASP 2026 risk-area IDs. JSON output changes from a raw array to a schema object;
consumers should update to `report.findings`. Legacy `--framework atlas` and
`--framework agentic-asi` are no longer accepted pending validated mappings.

## Ownership and scope

Paul Holder — [IsItSafe.pro](https://isitsafe.pro), operated by Dyismo Holdings LLC.
The public Lite repository is [MIT-licensed](LICENSE). The separate full AISecAudit
toolkit and client engagement records are not part of this repository.
For a human-led assessment, agree to written scope, authorization and handling
requirements before any assessment of third-party systems.
