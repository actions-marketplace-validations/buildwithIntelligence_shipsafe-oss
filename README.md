# ShipSafe OSS — Open-Core License PR Gate, SBOM, OSV/KEV & MCP Firewall

<!-- mcp-name: io.github.buildwithIntelligence/shipsafe -->

Zero-dependency (pure Python 3.11+ stdlib), zero-code-upload open-source compliance CLI, GitHub Action PR Gate, and MCP server for Claude, Cursor, Gemini, and Codex.

## Quick Start (PyPI or Source Checkout)
```bash
pip install shipsafe-mcp
shipsafe --local . \
  --policy eu-cra-2027 \
  --emit-exec-summary EXEC_SUMMARY.md \
  --emit-cyclonedx sbom.cdx.json \
  --emit-spdx sbom.spdx.json \
  --emit-notices THIRD_PARTY_NOTICES.txt \
  --check-slopsquatting \
  --fail-on-blocked
```
If `pip` warns that its user Scripts directory is not on `PATH` (common on Windows), use the same interpreter in module mode:
`python -m verify_candidates --local . ...`. From a source checkout without installing, run `python -B scripts/verify_candidates.py --local . ...`.

## Connect to Cursor / Claude / Gemini (MCP)
Install from PyPI:
```bash
pip install shipsafe-mcp
shipsafe-mcp --help
```
Point your MCP client at `shipsafe-mcp` (or `python -m shipsafe_mcp` if pip's Scripts directory is not on `PATH`). Running `shipsafe-mcp` with no arguments starts the stdio server. For a zero-install source checkout, run `python -B scripts/shipsafe_mcp.py` and see `08_ai_policy_pack/README.md` and `examples/reference_shipsafe_agent/.mcp.json` for the 30-second stdio MCP setup.

## One-Command Reference Agent Loop
```bash
python -B scripts/run_agent_loop.py --target <TARGET_REPO> --out-dir <OUT_DIR> --policy eu-cra-2027
```
Runs instruction scanning, local audit + OSV/KEV, replacements, CycloneDX 1.7/VEX,
SPDX 3.0.1, executive summary, notices, optional unsigned vault receipt, and folder
manifest validation. See `examples/reference_shipsafe_agent/AGENTS.md`.

## License & Branding
This open-core bundle is licensed under the Apache License, Version 2.0 (`LICENSE`).
Redistributions must retain the `NOTICE` file. The ShipSafe name, logo, and branding
are reserved trademarks and are not licensed for impersonation or implied endorsement.

## Commercial Pro Layer
The full 100+ verified permissive replacement graph, 13,993-repo local FTS5 intelligence index, weekly License-Flip Radar, and 48-hour Clean-IP & M&A Dossier service are available through ShipSafe Commercial.

## Technical-Evidence Disclaimer
Automated technical findings for engineering review — not a legal opinion or legal advice. This output is generated from automated static analysis of manifests, lockfiles, and license metadata. Static analysis can have false positives and false negatives and may not identify every license obligation, vulnerability, or restriction. The output is provided "AS IS" without warranty or indemnification of any kind. Qualified IP counsel is required to review and provide legal sign-off before relying on the output for commercial release, enterprise procurement, or M&A decisions.
