# AGENTS.md — Portable ShipSafe Compliance Guardrail Template

## Dependency & Supply-Chain Rules
1. **Pre-Install Verification:** Always call ShipSafe MCP `check_package(ecosystem, name, version?)` before installing any third-party package.
2. **Permissive License Policy:** Only install `MIT`, `Apache-2.0`, `BSD-3-Clause`, `BSD-2-Clause`, `ISC`, `CC0-1.0`, or `Unlicense` packages autonomously. Escalate `AGPL`, `GPL`, `LGPL`, `SSPL`, `BSL`, `UNKNOWN`, or `CISA KEV` findings for human approval.
3. **Verified Replacements:** When a package is blocked, call `find_safe_replacement(ecosystem, blocked_package)` instead of guessing alternatives from memory.
4. **Pre-PR Audit:** Run `audit_lockfile(path, policy="eu-cra-2027")` before opening dependency PRs.
5. **Legal Boundary:** Automated technical findings for engineering review — not a legal opinion. This is not legal advice.
