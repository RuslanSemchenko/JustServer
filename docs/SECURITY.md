# Security Policy

## Supported versions

JustServer is under active development and does not currently publish stable releases or maintenance branches. Security fixes are made against the latest state of the default branch; older commits are not guaranteed to receive backports. Deployments should track a current, reviewed revision rather than assume that an old checkout is supported.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through [GitHub Security Advisories](https://github.com/RuslanSemchenko/JustServer/security/advisories/new). Do not open a public issue or disclose exploit details before coordinating with the maintainers.

If private reporting through GitHub is not available, e-mail the maintainer at `ruslansem [dot] developer [at] gmail [dot] com` (replace `[dot]` with `.` and `[at]` with `@`). Please put `[JustServer security]` in the subject line.

We aim to acknowledge a report within 3 business days and provide an initial assessment within 7 calendar days. Remediation and disclosure timing will be coordinated with the reporter; response times are goals, not a guarantee.

Please include the affected revision, component, impact, prerequisites, and a concise reproduction or proof of concept. Avoid including real user data, credentials, or production secrets.

## Scope

Reports are in scope when they demonstrate a security impact in JustServer itself, such as remote code execution, authentication or TLS-validation bypass, request smuggling, path traversal, unauthorized access to files or metrics, bypass of security controls, or denial of service beyond the documented resource limits. Relevant areas include the HTTP parsers and protocols, WAF, file handler, FastCGI/proxy clients, TLS/ACME, connection and anti-bot limits, and the WASM interpreter/plugin boundary.

The following are generally not vulnerabilities without a concrete security impact: unsupported or obsolete revisions; incorrect deployment settings or missing host-level controls; issues requiring an already-compromised host or administrator credentials; expected behavior of explicitly enabled experimental features; and reports of missing hardening that do not show an exploitable impact.

## Project security status

This project is in active development and has not undergone an independent external security audit. Do not treat its security features as a substitute for deployment review, monitoring, or defense in depth. The WASM runtime is experimental and disabled by default; enable it only after assessing the risks for your workload.