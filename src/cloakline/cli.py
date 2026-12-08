"""Command-line interface for cloakline (`scrub`, `scan`, and `check`)."""

from __future__ import annotations

import argparse
import bisect
import contextlib
import json
import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from cloakline import __version__
from cloakline.detectors.registry import VALID_PROFILES
from cloakline.engine import Cloakline
from cloakline.exceptions import CloaklineError
from cloakline.types import ActionType, Finding, Policy, Severity

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


@dataclass(frozen=True)
class _FileFinding:
    uri: str
    line: int
    column: int
    finding: Finding


def _configure_stdio() -> None:
    """Ensure UTF-8 output on Windows consoles when supported."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(OSError):
                reconfigure(encoding="utf-8", errors="replace")


def _line_starts(text: str) -> list[int]:
    starts = [0]
    for idx, ch in enumerate(text):
        if ch == "\n":
            starts.append(idx + 1)
    return starts


def _offset_to_line_col(starts: list[int], offset: int) -> tuple[int, int]:
    line_idx = bisect.bisect_right(starts, offset) - 1
    line_num = max(1, line_idx + 1)
    col_num = max(1, offset - starts[line_idx] + 1)
    return line_num, col_num


def _iter_scannable_files(raw_paths: Sequence[str], max_file_size: int) -> list[tuple[Path, str]]:
    """Expand files/directories into sorted ``(absolute_path, posix_relative_uri)`` pairs."""
    cwd = Path.cwd().resolve()
    collected: dict[Path, str] = {}

    for raw in raw_paths:
        target = Path(raw).resolve()
        if not target.exists():
            raise CloaklineError(f"Path does not exist: {raw}")

        if target.is_file():
            try:
                rel = target.relative_to(cwd).as_posix()
            except ValueError:
                rel = target.name
            if target.stat().st_size <= max_file_size:
                collected[target] = rel
            continue

        for root, dirs, files in os.walk(target):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
            root_path = Path(root)
            for filename in sorted(files):
                file_path = root_path / filename
                try:
                    size = file_path.stat().st_size
                except OSError:
                    continue
                if size > max_file_size:
                    continue
                try:
                    rel = file_path.relative_to(cwd).as_posix()
                except ValueError:
                    rel = file_path.relative_to(target).as_posix()
                collected[file_path] = rel

    return sorted(collected.items(), key=lambda item: item[1])


def _read_text_if_not_binary(path: Path) -> str | None:
    try:
        raw_bytes = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw_bytes[:8192]:
        return None
    return raw_bytes.decode("utf-8", errors="replace")


def _build_engine(
    *,
    profile: str,
    action_name: str = "redact",
    hmac_key_env: str = "CLOAKLINE_HMAC_KEY",
) -> Cloakline:
    action_type = ActionType(action_name)
    policy = Policy(default_action=action_type)
    hmac_key: str | None = None
    if action_type == ActionType.PSEUDONYM:
        hmac_key = os.environ.get(hmac_key_env)
        if not hmac_key:
            raise CloaklineError(
                f"Pseudonym action requires environment variable {hmac_key_env!r} to be set."
            )
    return Cloakline(profile=profile, policy=policy, hmac_key=hmac_key)


def _scan_paths(
    paths: Sequence[str],
    *,
    profile: str,
    max_file_size: int,
) -> tuple[int, list[_FileFinding]]:
    engine = _build_engine(profile=profile)
    files = _iter_scannable_files(paths, max_file_size=max_file_size)
    results: list[_FileFinding] = []
    scanned_count = 0

    for file_path, uri in files:
        content = _read_text_if_not_binary(file_path)
        if content is None:
            continue
        scanned_count += 1
        report = engine.inspect(content)
        if not report.has_findings:
            continue
        starts = _line_starts(content)
        for finding in report.findings:
            line, col = _offset_to_line_col(starts, finding.start)
            results.append(_FileFinding(uri=uri, line=line, column=col, finding=finding))

    return scanned_count, results


def _render_sarif(findings: Sequence[_FileFinding]) -> str:
    rules_map: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for item in findings:
        f = item.finding
        if f.detector_id not in rules_map:
            rules_map[f.detector_id] = {
                "id": f.detector_id,
                "name": f.detector_id,
                "shortDescription": {"text": f"Detect {f.detector_id} ({f.category.value})"},
                "defaultConfiguration": {"level": _SARIF_LEVEL[f.severity]},
                "properties": {"category": f.category.value, "severity": f.severity.value},
            }
        sarif_results.append(
            {
                "ruleId": f.detector_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {
                    "text": (
                        f"Detected {f.detector_id} ({f.severity.value}); "
                        f"redacted as {f.replacement}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": item.uri},
                            "region": {
                                "startLine": item.line,
                                "startColumn": item.column,
                            },
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
            }
        )

    document: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cloakline",
                        "version": __version__,
                        "informationUri": "https://github.com/cloakline/cloakline",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(document, indent=2)


def _render_json_scan(files_scanned: int, findings: Sequence[_FileFinding]) -> str:
    payload = {
        "tool": "cloakline",
        "version": __version__,
        "files_scanned": files_scanned,
        "total_findings": len(findings),
        "results": [
            {
                "uri": item.uri,
                "line": item.line,
                "column": item.column,
                **item.finding.to_dict(),
            }
            for item in findings
        ],
    }
    return json.dumps(payload, indent=2)


def _render_text_scan(files_scanned: int, findings: Sequence[_FileFinding]) -> str:
    lines = [
        f"{item.uri}:{item.line}:{item.column} "
        f"[{item.finding.severity.value.upper()}] {item.finding.detector_id} -> "
        f"{item.finding.replacement}"
        for item in findings
    ]
    lines.append(f"Scanned {files_scanned} file(s); {len(findings)} finding(s).")
    return "\n".join(lines)


def _write_output(text: str, output_path: str, stdout: TextIO) -> None:
    if output_path == "-":
        stdout.write(text)
        if text and not text.endswith("\n"):
            stdout.write("\n")
        return
    Path(output_path).write_text(text, encoding="utf-8")


def _cmd_scrub(args: argparse.Namespace, stdin: TextIO, stdout: TextIO) -> int:
    engine = _build_engine(
        profile=args.profile,
        action_name=args.action,
        hmac_key_env=args.hmac_key_env,
    )
    if args.input == "-":
        raw_text = stdin.read()
    else:
        raw_text = Path(args.input).read_text(encoding="utf-8", errors="replace")

    if args.json:
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise CloaklineError(f"Invalid JSON input: {exc}") from exc
        scrubbed_obj, report = engine.scrub_with_report(parsed)
        rendered = json.dumps(scrubbed_obj, indent=2, ensure_ascii=False)
    else:
        scrubbed_val, report = engine.scrub_with_report(raw_text)
        rendered = str(scrubbed_val)

    _write_output(rendered, args.output, stdout)
    if args.report_file:
        Path(args.report_file).write_text(
            json.dumps(report.to_dict(), indent=2),
            encoding="utf-8",
        )
    return 0


def _cmd_scan_or_check(args: argparse.Namespace, stdout: TextIO, *, is_check: bool) -> int:
    files_scanned, findings = _scan_paths(
        args.paths,
        profile=args.profile,
        max_file_size=args.max_file_size,
    )
    if args.format == "sarif":
        rendered = _render_sarif(findings)
    elif args.format == "json":
        rendered = _render_json_scan(files_scanned, findings)
    else:
        rendered = _render_text_scan(files_scanned, findings)

    _write_output(rendered, args.output, stdout)

    if is_check:
        threshold = _SEVERITY_ORDER[Severity(args.fail_on)]
        triggered = any(_SEVERITY_ORDER[item.finding.severity] >= threshold for item in findings)
        return 1 if triggered else 0
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct and return the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="cloakline",
        description="Zero-dependency secret & PII redaction and scanning CLI.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)
    profile_choices = sorted(VALID_PROFILES)

    scrub_parser = subparsers.add_parser(
        "scrub", help="Scrub secrets and PII from stdin or a file."
    )
    scrub_parser.add_argument(
        "-i", "--input", default="-", help="Input file path or '-' for stdin."
    )
    scrub_parser.add_argument(
        "-o", "--output", default="-", help="Output file path or '-' for stdout."
    )
    scrub_parser.add_argument("--profile", choices=profile_choices, default="default")
    scrub_parser.add_argument(
        "--action",
        choices=[a.value for a in ActionType if a != ActionType.CUSTOM],
        default=ActionType.REDACT.value,
    )
    scrub_parser.add_argument(
        "--hmac-key-env",
        default="CLOAKLINE_HMAC_KEY",
        help="Environment variable containing HMAC key for pseudonym action.",
    )
    scrub_parser.add_argument(
        "--json",
        action="store_true",
        help="Parse input as JSON and apply structured key/value redaction.",
    )
    scrub_parser.add_argument(
        "--report-file",
        default="",
        help="Optional path to write a secret-free JSON redaction report.",
    )

    for cmd_name, help_text in (
        ("scan", "Scan files or directories and emit text, JSON, or SARIF 2.1.0."),
        ("check", "Scan files and exit non-zero if findings meet severity threshold."),
    ):
        p = subparsers.add_parser(cmd_name, help=help_text)
        p.add_argument("paths", nargs="*", default=["."], help="Files or directories to scan.")
        p.add_argument("--profile", choices=profile_choices, default="default")
        p.add_argument("--format", choices=["text", "json", "sarif"], default="text")
        p.add_argument("-o", "--output", default="-", help="Output file path or '-' for stdout.")
        p.add_argument("--max-file-size", type=int, default=2_097_152)
        if cmd_name == "check":
            p.add_argument(
                "--fail-on",
                choices=[s.value for s in Severity],
                default=Severity.LOW.value,
                help="Minimum severity that triggers exit status 1.",
            )

    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Run the cloakline CLI and return a POSIX exit code."""
    _configure_stdio()
    active_stdin = stdin if stdin is not None else sys.stdin
    active_stdout = stdout if stdout is not None else sys.stdout
    active_stderr = stderr if stderr is not None else sys.stderr

    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
        if args.command == "scrub":
            return _cmd_scrub(args, active_stdin, active_stdout)
        if args.command == "scan":
            return _cmd_scan_or_check(args, active_stdout, is_check=False)
        if args.command == "check":
            return _cmd_scan_or_check(args, active_stdout, is_check=True)
        return 2
    except CloaklineError as exc:
        active_stderr.write(f"cloakline error: {exc}\n")
        return 2
