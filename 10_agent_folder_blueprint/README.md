# 10_agent_folder_blueprint — Reusable Folder-as-an-Agent Blueprint (OPP-14)

A pure-stdlib generator + validator that creates a portable **Folder-as-an-Agent** workspace for any domain: a compact `AGENTS.md` router, numbered knowledge folders, outcome-first operating rules, and optional ShipSafe AI-assistant guardrails.

## Why

- **Compact routing instead of context dumping:** `AGENTS.md` points agents at only the folder needed for the task.
- **Safe by construction:** generated instruction files are scanned with ShipSafe's own prompt-injection scanner before writing; malicious name/purpose input is rejected.
- **No accidental overwrites:** refuses non-empty targets unless `--overwrite` is passed, and even then preserves unrelated files.
- **Auditable:** emits `.agent-folder-blueprint.json` with the blueprint version, file list, and SHA-256 digests.

## CLI

```powershell
# Show blueprint spec (JSON)
python -B scripts/agent_folder_blueprint.py show

# Generate a reusable Folder-as-an-Agent workspace
python -B scripts/agent_folder_blueprint.py scaffold C:\path\to\new-agent `
  --name "Procurement Intelligence Agent" `
  --purpose "Answer supplier-risk questions from cited local snapshots." `
  --no-policy-pack

# Validate structure + instruction safety
python -B scripts/agent_folder_blueprint.py validate C:\path\to\new-agent
```

- `--overwrite` updates generated files in place without deleting your custom files.
- `--no-policy-pack` skips copying `08_ai_policy_pack/` dependency guardrails.
- `validate` exits `0` when valid, `2` when invalid, and includes scanner verdict/findings.

## What Gets Generated

- `AGENTS.md`, `README.md`, `CHANGELOG.md`, `.gitignore`
- Numbered folders: `01_catalog/`, `02_signals/`, `03_risks/`, `04_parts/`, `05_snapshots/`, `06_playbooks/` (with `START_HERE.md`), `08_ai_policy_pack/`, `logs/`
- Optional policy pack files: `.cursorrules`, `CLAUDE.md`, `AGENTS_TEMPLATE.md`, `README.md`, and `mcp_config.example.json`
- `.agent-folder-blueprint.json` manifest with SHA-256 hashes

For a runnable end-to-end example, see [`examples/reference_shipsafe_agent/`](../examples/reference_shipsafe_agent/README.md) and [`scripts/run_agent_loop.py`](../scripts/run_agent_loop.py).

## Python API

```python
import sys
sys.path.insert(0, "scripts")
from agent_folder_blueprint import (
    scaffold_agent_folder,
    validate_agent_folder,
    load_blueprint_spec,
)

spec = load_blueprint_spec()
summary = scaffold_agent_folder("demo-agent", name="Demo Agent", purpose="Cited answers.")
report = validate_agent_folder("demo-agent")
assert report["valid"] is True
```

## Machine-Readable Spec Files

- [`blueprint.json`](blueprint.json) — folders, core files, agent entry files, mandatory rule summaries.
- [`AGENTS.template.md`](AGENTS.template.md) — `{{NAME}}`, `{{PURPOSE}}`, and `{{MISSING_MARKER}}` placeholders.
- Generated workspaces are checked against ShipSafe's agent-instruction scanner; automated findings are for engineering review — not a legal opinion, and not legal advice.
