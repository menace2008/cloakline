"""Integration tests for the cloakline CLI (`scrub`, `scan`, and `check`)."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from cloakline.cli import main


def test_cli_scrub_stdin_json_and_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLOAKLINE_HMAC_KEY", "cli-test-hmac-key-at-least-16-bytes")
    report_path = tmp_path / "report.json"
    stdin = io.StringIO('{"email": "alice@example.com", "password": "secret"}')
    stdout = io.StringIO()
    stderr = io.StringIO()

    code = main(
        [
            "scrub",
            "--json",
            "--action",
            "pseudonym",
            "--report-file",
            str(report_path),
        ],
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
    )
    assert code == 0
    assert stderr.getvalue() == ""
    scrubbed = json.loads(stdout.getvalue())
    assert scrubbed["email"].startswith("[EMAIL:hmac_")
    assert scrubbed["password"].startswith("[PASSWORD:hmac_")

    report_data = json.loads(report_path.read_text(encoding="utf-8"))
    assert report_data["total_findings"] == 2
    assert "alice@example.com" not in json.dumps(report_data)


def test_cli_scan_sarif_and_check_exit_codes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    sub = tmp_path / "app"
    sub.mkdir()
    secret_file = sub / "config.py"
    secret_file.write_text(
        'USER_EMAIL = "alice@example.com"\nAWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n',
        encoding="utf-8",
    )
    (sub / "binary.bin").write_bytes(b"\x00\x01\x02AKIAIOSFODNN7EXAMPLE")

    sarif_out = io.StringIO()
    code_scan = main(["scan", str(tmp_path), "--format", "sarif"], stdout=sarif_out)
    assert code_scan == 0

    sarif = json.loads(sarif_out.getvalue())
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "cloakline"
    results = run["results"]
    assert len(results) == 2

    # Verify normalized POSIX URIs, 1-based line numbers, and zero raw secret leakage
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results}
    assert uris == {"app/config.py"}
    lines = {r["locations"][0]["physicalLocation"]["region"]["startLine"] for r in results}
    assert lines == {1, 2}
    serialized_sarif = json.dumps(sarif)
    assert "alice@example.com" not in serialized_sarif
    assert "AKIAIOSFODNN7EXAMPLE" not in serialized_sarif

    # `check` fails when findings meet threshold
    check_out = io.StringIO()
    assert main(["check", str(tmp_path), "--fail-on", "critical"], stdout=check_out) == 1

    # `check` passes on clean directory
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "ok.txt").write_text("hello world\n", encoding="utf-8")
    assert main(["check", str(clean_dir)], stdout=io.StringIO()) == 0


def test_cli_errors_return_exit_code_2(tmp_path: Path) -> None:
    stderr = io.StringIO()
    missing = tmp_path / "does_not_exist"
    code = main(["scan", str(missing)], stdout=io.StringIO(), stderr=stderr)
    assert code == 2
    assert "cloakline error" in stderr.getvalue()
