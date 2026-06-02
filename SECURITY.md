# Security Policy

## Supported Versions

`aichecker` is pre-1.0. Security fixes will target the latest commit on the default branch until formal releases begin.

## Reporting a Vulnerability

Please do not report vulnerabilities through public GitHub issues.

Until a dedicated security contact is configured, use GitHub private vulnerability reporting if it is enabled for the repository. If it is not enabled yet, open a minimal public issue that says you have a security report to share, without exploit details, secrets, payloads, logs, or affected targets.

Useful details to include privately:

- Affected commit or version.
- Impact and realistic attack scenario.
- Minimal reproduction steps.
- Whether the issue causes false negatives, false positives, data leakage, command execution, or unsafe blocking behavior.
- Any suggested fix.

## Handling Sensitive Logs

AI API logs can contain prompts, customer data, tool arguments, tokens, credentials, and internal system prompts. When reporting issues:

- Redact secrets and personal data.
- Do not attach production logs unless they have been sanitized.
- Prefer minimal synthetic examples.
- Assume prompts and tool arguments may be sensitive.

## Scope

In scope:

- Scanner false negatives that miss clear malicious behavior.
- Scanner bugs that leak or mishandle sensitive log data.
- CLI behavior that could cause unsafe automation decisions.
- Rule bypasses with realistic AI API behavior.

Out of scope:

- Generic model jailbreaks without an `aichecker` impact.
- Attacks that require modifying local source code first.
- Reports based only on intentionally malformed local test data with no realistic use case.
