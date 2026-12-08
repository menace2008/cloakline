# CLI Reference

The `cloakline` console entry point provides three subcommands: `scrub`, `scan`, and `check`.

## `cloakline scrub`

Scrub secrets and PII from stdin or a file.

```bash
cloakline scrub [--input PATH|-] [--output PATH|-] [--profile default|strict|ai|pci] \
  [--action redact|partial|pseudonym|hash] [--hmac-key-env VAR] [--json] [--report-file PATH]
```

- When `--action pseudonym` is used, `cloakline` reads the HMAC key from `--hmac-key-env` (default: `CLOAKLINE_HMAC_KEY`).
- `--json` parses structured JSON input and preserves JSON formatting on output.

## `cloakline scan`

Recursively scan files or directories (skipping `.git`, `.venv`, `node_modules`, `__pycache__`, and binary files).

```bash
cloakline scan [PATHS...] [--profile default|strict|ai|pci] \
  [--format text|json|sarif] [--output PATH|-] [--max-file-size BYTES]
```

- `--format sarif` produces SARIF 2.1.0 with normalized POSIX URIs, 1-based line/column positions, and secret-free messages.

## `cloakline check`

Run a scan as a CI gate and exit `1` if any finding meets or exceeds `--fail-on`.

```bash
cloakline check [PATHS...] [--profile default|strict|ai|pci] \
  [--format text|json|sarif] [--fail-on low|medium|high|critical]
```

### Exit Codes

- `0`: Success (or no findings meeting `--fail-on` threshold for `check`).
- `1`: Findings met or exceeded `--fail-on` threshold (`check`).
- `2`: Invalid configuration, missing path, invalid JSON, or missing HMAC env var.
