# Security Policy

## Supported Versions

Only the latest default branch (`main`) and the most recent tagged release receive
security rule updates and bug fixes.

## Reporting a Vulnerability

If you discover a security defect in the scanner scripts (for example, path
traversal, ReDoS, symlink escape, secret redaction bypass, or command injection),
**please do not open a public issue**.

Instead, report it privately via **GitHub Security Advisories** ("Report a
vulnerability" under the repository's **Security** tab) and include:

1. Affected file and line range
2. Minimal reproduction input or command
3. Expected vs. actual behavior and estimated impact

## Scope Note

`examples/vulnerable/` contains **intentionally flawed synthetic fixtures**
used strictly for automated regression testing of `scripts/security-check.mjs`.
They are documented as unsafe and are not vulnerabilities in this project.
