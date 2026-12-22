# Release process

ContextPermit has not yet been published to PyPI. Before the first release:

1. Create and verify the ContextPermit project on PyPI.
2. Configure a PyPI Trusted Publisher for this GitHub repository and the Publish to PyPI workflow.
3. Confirm package metadata, license, README rendering, and supported Python versions.
4. Ensure the CI and CodeQL workflows are green on the exact release commit.
5. Update the version in pyproject.toml and the changelog.
6. Create and push a signed or otherwise verified version tag, for example v0.1.0.
7. Confirm the GitHub Actions publish workflow and install the released package in a clean environment.

The release workflow uses OpenID Connect trusted publishing. It does not store a long-lived PyPI API token in GitHub secrets. Do not tag a release until the PyPI Trusted Publisher has been configured.
