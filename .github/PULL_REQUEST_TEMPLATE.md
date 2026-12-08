## Summary
<!-- Briefly describe what this PR changes and why. -->

## Related Issue
Closes #

## Checklist
- [ ] Zero new runtime dependencies added (`pyproject.toml` `dependencies = []`).
- [ ] All new code is strictly typed (`mypy` passes with zero errors).
- [ ] ReDoS safety verified (bounded quantifiers, `tests/unit/test_redos.py` passes).
- [ ] Unit and/or integration tests added using synthetic data only (no real secrets).
- [ ] `ruff check .`, `ruff format --check .`, `pytest`, and `bandit -r src` pass locally.
