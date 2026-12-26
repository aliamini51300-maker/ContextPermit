# Releasing ContextPermit

ContextPermit is not published on PyPI yet. The repository includes a release
workflow that uses PyPI Trusted Publishing (GitHub OIDC), avoiding long-lived
PyPI API tokens in GitHub secrets.

## One-time PyPI setup

Before publishing the first release:

1. Create or claim the `contextpermit` project on PyPI, if the name is available.
2. In PyPI project settings, add a Trusted Publisher for GitHub Actions:
   - Owner: `aliamini51300-maker`
   - Repository: `ContextPermit`
   - Workflow: `publish.yml`
   - Environment: `pypi`
3. In GitHub repository settings, create a deployment environment named
   `pypi`. Add required reviewers if the repository's release process needs
   human approval.
4. Confirm the latest CI, CodeQL, package build, wheel smoke test, and
   PostgreSQL integration checks are green before tagging a release.

## Release procedure

1. Update the version in `pyproject.toml` and `CHANGELOG.md`.
2. Run the full test, lint, type-check, and package-build commands locally.
3. Push a version tag such as `v0.1.0` only after the release candidate is
   reviewed and all required checks pass.
4. Create a GitHub Release for that tag. Publishing the release triggers
   `.github/workflows/publish.yml`.
5. Verify the published files and installation from a clean environment.

The workflow builds source and wheel distributions, transfers them as an
artifact, and publishes them using the configured OIDC trust relationship.
It deliberately does not run on arbitrary branch pushes.

## Release safety

- Never commit PyPI API tokens or private signing keys.
- Do not publish a release while CI is failing or security-sensitive behavior
  is still being changed.
- Treat the first public version as alpha until compatibility and deployment
  behavior have been validated by external users.
- Verify the exact release tag, package metadata, and changelog before
  publishing; a GitHub Release is a public distribution event.
