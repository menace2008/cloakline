#!/usr/bin/env bash
set -euo pipefail

# Scan workspace and emit SARIF 2.1.0 for GitHub Code Scanning
cloakline scan . --profile strict --format sarif --output cloakline-results.sarif

# Gate CI on medium or higher findings
cloakline check src/ --profile default --fail-on medium
