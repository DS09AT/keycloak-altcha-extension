# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not use public issues, pull requests or discussions for this.

Include the affected version, the Keycloak version and the steps to reproduce.

## Supported versions

Security fixes go into the latest release. The extension is tested against the Keycloak version named in `pom.xml` (`keycloak.version`).

## Verifying a release

Releases are built and attested by the workflow `.github/workflows/release-please.yml` on `main`. The README section "Installation" shows how to check the checksum and the build provenance of a downloaded JAR.

## Scope

In scope are the provider code, the bundled scripts and templates, and the build and release workflows. Vulnerabilities in Keycloak itself or in the ALTCHA libraries belong to those projects. A report that concerns them is forwarded there.
