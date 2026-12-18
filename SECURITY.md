# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems.

Report vulnerabilities privately by email to **<SECURITY-CONTACT-EMAIL: to be provided by the maintainer>**, or through
GitHub's private vulnerability reporting ("Report a vulnerability" on the repository's Security tab) if it is enabled.

Please include:

- the affected component (relay, gate/sensor in `agentflick/inference`, panel, scanner, `enterprise/substrate`, lab),
- the version or commit,
- steps to reproduce, and what an attacker gains (for example: data leaves without a cut, the gate can be bypassed,
  the relay can be skipped, the admin panel can be reached without the token).

We will acknowledge the report, keep you informed while we investigate, and credit you in the release notes unless
you prefer otherwise.

## Scope

AgentFlick limits and reduces data exfiltration; it does not claim to prevent it. Known limits are listed in the
README under "What it does NOT protect against" and in [docs/invisible-channels.md](docs/invisible-channels.md).
A report that shows a way around a protection the documentation claims is in scope. A report that restates a
documented limit is welcome but is treated as a feature request.

## Supported versions

Only the latest release on the `main` branch receives security fixes.
