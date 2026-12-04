# Releasing

A pushed tag `vX.Y.Z` builds and publishes to PyPI through `.github/workflows/release.yml`,
using PyPI trusted publishing. No token is stored in the repository or on a laptop.

## Steps

1. Set `__version__` in `column_fingerprints/__init__.py` and add a `CHANGELOG.md` entry.
2. Check: `ruff check . && mypy && pytest -q && python -m build && twine check dist/*`.
3. Commit "Release X.Y.Z", tag `vX.Y.Z`, then `git push origin main --follow-tags`.

The workflow refuses a tag that does not match `__version__`, since a PyPI version cannot
be replaced once uploaded.

## One-time setup on PyPI

Trusted publishing needs the publisher registered on PyPI by a project owner:
pypi.org, Your account, Publishing, then add a GitHub publisher with

| Field | Value |
| --- | --- |
| PyPI project name | `column-fingerprints` |
| Owner | `arango-solutions-org` |
| Repository | `column-fingerprints` |
| Workflow | `release.yml` |
| Environment | `pypi` |
