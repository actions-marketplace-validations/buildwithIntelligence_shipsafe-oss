# ShipSafe OSS — AI Policy Pack & MCP Setup (30 Seconds)

Drop these files into any customer or internal repository so **Claude Code, Cursor, Gemini CLI, Windsurf, and Codex** automatically check packages against ShipSafe *before* installing them.

## 1. Connect the Pure-Stdlib ShipSafe MCP Server
**From PyPI (recommended):** `pip install shipsafe-mcp`, run `shipsafe-mcp --help`, then configure your MCP client command as `shipsafe-mcp` (or `python -m shipsafe_mcp` if pip's user Scripts folder is not on `PATH`). With no arguments it starts the stdio JSON-RPC server.

**Zero-install from a checkout:** add the snippet from [`mcp_config.example.json`](mcp_config.example.json) to your IDE/CLI MCP settings (update the path to your local `scripts/shipsafe_mcp.py`). Zero `pip install` required.

**Local CLI outside MCP:** `shipsafe --local <path> ...` from PyPI, or `python -m verify_candidates --local <path> ...` if Scripts is not on `PATH` (source checkout: `python -B scripts/verify_candidates.py --local <path> ...`).

## 2. Copy the Policy Files Into Your Target Repo
- **Cursor / Windsurf:** copy `.cursorrules`
- **Claude Code:** copy `CLAUDE.md`
- **Universal (Linux Foundation `AGENTS.md` standard):** copy `AGENTS_TEMPLATE.md` as `AGENTS.md`

## 3. Exposed MCP Tools
- `check_package(ecosystem, name, version?, offline?)` — license, OSV.dev, CISA KEV, and slopsquatting check
- `find_safe_replacement(ecosystem, blocked_package)` — verified permissive swaps + migration notes
- `audit_lockfile(path, policy?, offline?, check_slopsquatting?)` — full local lockfile audit
- `search_safe_catalog(query, limit?, exclude_traps?)` — sub-20ms SQLite FTS5 search over 13,993 vetted repos
