# ShipSafe Reference Folder-as-an-Agent

Portable reference agent workspace generated from the OPP-14 blueprint. It wires
the instruction scanner, local compliance/OSV/KEV audit, replacement lookup,
CycloneDX 1.7 + VEX, SPDX 3.0.1, executive summary, notices, optional unsigned
vault receipt, and manifest validation into one command.

## Quick Start

From the ShipSafe workspace root (or extracted open-core root):

```powershell
python -B scripts/run_agent_loop.py `
  --target C:\path\to\target-repo `
  --out-dir C:\temp\shipsafe-agent-out `
  --policy eu-cra-2027 `
  --vault-db C:\temp\shipsafe-agent-out\vault.sqlite3 `
  --tenant acme
```

Use `--offline` for air-gapped runs (skips registry, OSV.dev, and CISA KEV).
See `AGENTS.md` for exact commands, boundaries, and stop/escalation rules.

## MCP Setup

Copy `.mcp.json` into your MCP client settings and replace
`<ABSOLUTE_PATH_TO_SHIPSafe>` with the absolute path to this repository or
open-core bundle. The server is pure Python stdlib over stdio JSON-RPC 2.0.
