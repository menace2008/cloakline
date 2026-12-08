# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities, ReDoS vectors, or secret-leakage bypasses.

Instead, report vulnerabilities privately via GitHub Security Advisories (`https://github.com/cloakline/cloakline/security/advisories/new`).

Include:
- Affected version and Python version
- Minimal reproduction using synthetic test inputs
- Expected vs. actual behavior

We aim to acknowledge reports within 48 hours and provide a remediation timeline within 7 days.

## Security Design Guarantees

- **Zero runtime dependencies**: Minimizes transitive supply-chain exposure.
- **Secret-free findings**: `Finding`, `RedactionReport`, `Match.__repr__`, JSON exports, and SARIF 2.1.0 outputs never include raw secret values.
- **Explicit HMAC keying**: `HmacPseudonymizer` requires an explicit key (`>= 16` bytes) or explicit `ephemeral=True` opt-in.
- **ReDoS regression testing**: Every built-in detector is verified against adversarial inputs in CI.
