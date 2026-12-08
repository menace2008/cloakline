# Step-by-Step GitHub & PyPI Launch Guide

Follow these steps to publish `cloakline` cleanly with zero manual PyPI API tokens (using OIDC Trusted Publishing) and full supply-chain hygiene.

---

## 1. Pre-Launch Local Verification

### Linux / macOS (bash)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy
mypy --strict dashboard
pytest --cov=cloakline
bandit -r src dashboard
pip-audit
python -m build
twine check dist/*
```

### Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy
mypy --strict dashboard
pytest --cov=cloakline
bandit -r src dashboard
pip-audit
python -m build
twine check dist\*
```

---

## 2. Verify PyPI Package Name Availability

Confirm `https://pypi.org/project/cloakline/` returns `404` right before publishing, then reserve via Trusted Publishing rather than uploading manually with long-lived tokens.

---

## 3. Initialize Git & Push to GitHub

### Linux / macOS (bash)

```bash
git init -b main
git add .
git commit -m "feat: initial v0.1.0 release of cloakline"
git remote add origin https://github.com/<your-org-or-user>/cloakline.git
git push -u origin main
```

### Windows (PowerShell)

```powershell
git init -b main
git add .
git commit -m "feat: initial v0.1.0 release of cloakline"
git remote add origin https://github.com/<your-org-or-user>/cloakline.git
git push -u origin main
```

*(Note: Update repository URLs in `SECURITY.md`, `.github/ISSUE_TEMPLATE/config.yml`, and `src/cloakline/cli.py` if you publish under a different GitHub username/organization than `cloakline/cloakline`.)*

---

## 4. Configure GitHub Repository Security & Branch Protection

In GitHub Repository **Settings**:
1. **Code security & analysis**: Enable Dependabot alerts, Dependabot security updates, Secret scanning, and Push protection.
2. **Environments**: Create an environment named `pypi` (matching `.github/workflows/release.yml`) and optionally add required reviewers for tag deployments.
3. **Branch protection (`main`)**: Require pull requests, require status checks (`Lint & Typecheck`, `Test`, `Package Build & Twine Check`, `Validate PR Title & Hygiene`), and disallow force pushes.

---

## 5. Configure PyPI Trusted Publishing (Pending Publisher)

On [PyPI](https://pypi.org/manage/account/publishing/):
1. Go to **Add a new pending publisher**.
2. Enter:
   - **PyPI Project Name**: `cloakline`
   - **Owner**: `<your-org-or-user>`
   - **Repository name**: `cloakline`
   - **Workflow name**: `release.yml`
   - **Environment name**: `pypi`

---

## 6. Tag & Publish `v0.1.0`

### Linux / macOS & Windows PowerShell

```bash
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin v0.1.0
```

GitHub Actions `.github/workflows/release.yml` will build the sdist and wheel, generate SLSA build provenance attestations, and publish to PyPI via OIDC.

---

## 7. Post-Publish Verification

```bash
pip install cloakline==0.1.0
cloakline --version
```
