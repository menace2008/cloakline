# Contributing to cloakline

Thank you for your interest in contributing to `cloakline`!

## Core Principles

1. **Zero runtime dependencies**: `src/cloakline/` must only import from the Python `>=3.10` standard library.
2. **Strict typing**: All source code must pass `mypy` (`--strict`, targeting Python 3.10).
3. **ReDoS safety**: Every regex pattern must use bounded quantifiers and pass `tests/unit/test_redos.py`.
4. **Never commit real credentials**: Use synthetic test fixtures only.

## Development Workflow

1. Fork and clone the repository.
2. Create a virtual environment and install dev dependencies:
   ```bash
   python -m venv .venv
   pip install -e ".[dev]"
   ```
3. Run the full verification suite before opening a PR:
   ```bash
   ruff check .
   ruff format --check .
   mypy
   pytest --cov=cloakline
   bandit -r src
   ```
4. Use a Conventional Commit style PR title (e.g., `feat(detectors): add Twilio API key detector`).

## Pull Request Checklist

- Include unit or integration tests covering both true positives and near-miss false positives.
- Update `CHANGELOG.md` under `[Unreleased]` for user-facing changes.
- Ensure all CI checks pass across Python 3.10–3.13.
