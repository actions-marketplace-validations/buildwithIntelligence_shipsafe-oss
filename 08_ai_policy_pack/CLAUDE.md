# CLAUDE.md — ShipSafe Dependency & Compliance Guardrail

Follow `AGENTS.md` for repository instructions.

## Mandatory Pre-Install Dependency Gate
Before adding or upgrading any open-source dependency (`npm`, `PyPI`, `crates.io`, `Go`):
1. Invoke the ShipSafe MCP tool `check_package(ecosystem, name, version?)`.
2. Never install any package returning `BLOCKED` (AGPL/GPL/SSPL/BSL/Proprietary/Slopsquat) or `BLOCKED_CISA_KEV` without explicit human override.
3. When blocked, call `find_safe_replacement(ecosystem, blocked_package)` and propose verified permissive alternatives.
4. Before finalizing a PR, run `audit_lockfile(path)` to confirm zero copyleft traps and generate SBOM/notice evidence.
