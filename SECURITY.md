# Security Policy

## Supported versions

HOSTCHECK `v1.0.x` is the current release line, supporting Windows 10 / 11 x64 with Python 3.10 or newer.

| Version | Supported |
| --- | --- |
| v1.0.x | Yes |
| Older versions | No |

## Reporting a vulnerability

Please do not post sensitive vulnerability details in a public issue. Use GitHub's private reporting flow instead:

1. Open the repository's **Security** tab.
2. Click **Report a vulnerability**.
3. Submit the report privately to the maintainers.

If the private report form is unavailable, open a short public issue asking for a private reporting channel. Do not include exploit details, credentials, hostnames, or personal paths in that public issue.

A useful report includes:

- the affected HOSTCHECK version and Windows version/build;
- steps to reproduce the problem;
- expected and actual results;
- the possible impact and what part of HOSTCHECK is affected;
- minimal logs or screenshots needed to understand the issue, with hostnames, usernames, local paths, tokens, and other personal data removed.

## Handling process

The maintainer will confirm the report, assess the affected behavior and scope, and prepare a fix when needed. Fixes are published in a release and documented in [`CHANGELOG.md`](CHANGELOG.md). Reporters are credited in the release notes or changelog only if they want to be.

No fixed response time or service-level commitment is promised.

## Scope

This policy covers security issues in HOSTCHECK's own code and release files, including the read-only collector, rule engine, local web service, report export, and included page assets.

It does not cover:

- malware analysis or cleanup on a user's computer;
- vulnerabilities in Windows, Chrome, Edge, or other third-party software;
- findings produced by HOSTCHECK rules that are false positives or expected configuration risks;
- social engineering or physical access attacks.

HOSTCHECK is a read-only inspection tool. It does not modify system settings, stop processes, delete files, or upload collected data.
