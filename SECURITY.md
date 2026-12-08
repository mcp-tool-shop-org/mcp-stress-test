# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

**Preferred:** Open a [private Security Advisory](https://github.com/mcp-tool-shop-org/mcp-stress-test/security/advisories/new) on GitHub.

**Alternative:** Email `security@mcp-tool-shop.dev`

Please include:
- Type of vulnerability
- Affected version(s)
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

### Response SLAs

- **Acknowledgment:** Within 48 hours of report receipt
- **Triage & Assessment:** Within 7 days
- **Remediation & Coordinated Disclosure:** Within 90 days (critical/high issues prioritized for immediate patch release)

## Responsible Use

MCP Stress Test is a security testing tool. Please use it responsibly:

### DO
- Test systems you own or have explicit permission to test
- Use for defensive security research
- Use for CTF challenges and educational purposes
- Report vulnerabilities you discover responsibly

### DON'T
- Test systems without authorization
- Use for malicious purposes
- Distribute attack payloads outside of testing contexts
- Use to harm others

## Security Best Practices

When using MCP Stress Test:

1. **Isolate testing environments** - Don't test against production systems
2. **Protect generated outputs** - Attack patterns and evasions contain sensitive information
3. **Review before sharing** - Sanitize reports before sharing externally
4. **Keep updated** - Use the latest version for security fixes

## Acknowledgments

We thank the security research community for responsibly disclosing vulnerabilities.

Contributors will be acknowledged (with permission) in release notes.
