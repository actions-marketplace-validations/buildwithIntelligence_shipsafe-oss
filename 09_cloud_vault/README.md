# 09_cloud_vault — Thin Separate Cloud Evidence Vault & Sigstore Scaffold (OPP-11)

> **Optional and separate from the local-first scanner.** `verify_candidates.py --local` remains 100% offline and uploads zero source code. This scaffold only accepts evidence artifacts a client explicitly chooses to store (CycloneDX, SPDX, notices, executive summaries, audit reports, VEX).

## Quick Start

```powershell
# 1. Set a strong bearer token (never commit a real token)
$env:VAULT_API_TOKEN = "replace-with-a-long-random-secret"

# 2. Run the stdlib HTTP vault on localhost
python -B scripts/cloud_vault_scaffold.py --config 09_cloud_vault/config.example.json serve

# 3. Or use the CLI with SQLite directly
python -B scripts/verify_candidates.py --local . `
  --emit-cyclonedx shipsafe-sbom.cdx.json `
  --emit-spdx shipsafe-sbom.spdx.json `
  --emit-notices THIRD_PARTY_NOTICES.txt `
  --emit-exec-summary EXEC_SUMMARY.md `
  --no-registries

python -B scripts/cloud_vault_scaffold.py ingest --db vault.sqlite3 `
  --file shipsafe-sbom.cdx.json --kind cyclonedx --tenant acme

python -B scripts/cloud_vault_scaffold.py list --db vault.sqlite3 --tenant acme
python -B scripts/cloud_vault_scaffold.py verify --db vault.sqlite3 --id <evidence_id>
python -B scripts/cloud_vault_scaffold.py attest --db vault.sqlite3 --id <evidence_id> --tenant acme
```

Or chain the local audit, optional vault receipt, and unsigned attestation scaffold in one command:

```powershell
python -B scripts/run_agent_loop.py --target <TARGET_REPO> --out-dir <OUT_DIR> `
  --policy eu-cra-2027 --vault-db <OUT_DIR>\vault.sqlite3 --tenant acme
```

## HTTP API (Bearer Token Required)

Set `Authorization: Bearer $env:VAULT_API_TOKEN` on all endpoints except `/healthz`.

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/healthz` | Liveness + schema/signing mode (no auth) |
| `POST` | `/v1/evidence` | Ingest `{"content_base64": "...", "kind": "...", "filename": "...", "metadata": {...}}` |
| `GET` | `/v1/evidence?kind=cyclonedx&limit=100` | List metadata for the tenant (`X-Vault-Tenant` or `?tenant=`) |
| `GET` | `/v1/evidence/<id>` | Metadata + SHA-256 digest |
| `GET` | `/v1/evidence/<id>/content` | Raw artifact bytes (`X-Evidence-SHA256` header) |
| `GET` | `/v1/evidence/<id>/verify` | Recomputed SHA-256 integrity check |
| `POST` | `/v1/evidence/<id>/attest` | Build unsigned in-toto Statement + DSSE envelope + `cosign attest-blob` command template |
| `GET` | `/v1/attestations` | List stored attestation scaffolds |
| `GET` | `/v1/stats` | Tenant artifact counts, bytes, and retention summary |

## Storage Model

- Single SQLite file (`evidence` + `attestations` tables), stdlib `sqlite3` only.
- Every artifact stores `sha256`, `size_bytes`, `created_at`, `retention_days`, `retention_until`, and optional JSON metadata.
- Tenant identifiers are validated (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`); queries without an explicit `--tenant` in the CLI are admin-scoped, while HTTP requests default to the configured tenant.
- `EvidenceVault.prune_expired(dry_run=True)` previews retention expiry; `dry_run=False` removes expired artifacts and their attestation rows.

## Sigstore / Cosign Boundary (`unsigned_dsse_scaffold`)

- `create_attestation(...)` produces:
  - an **in-toto v1 Statement** (`subject[0].digest.sha256` = artifact digest),
  - an **unsigned DSSE envelope** (`signatures: []`),
  - a **`cosign attest-blob` argv template** for operator-side signing.
- This scaffold **never claims a verified signature** and never executes `cosign`. Real signing/verification must be performed externally with your own keyless or key-based Sigstore setup, and the resulting bundle should be ingested as `kind="attestation"`.
- Automated technical findings for engineering review — not a legal opinion; evidence is not legal advice and does not certify EU CRA / regulatory conformity.

## Security & Production Notes

- Default bind is `127.0.0.1`. Put behind TLS and your own reverse proxy/SSO for multi-user deployments.
- Use a long random bearer token via `VAULT_API_TOKEN`; config supports `${VAR}` / `env:VAR` references so real secrets stay out of files.
- Request bodies are capped (default artifact limit 10 MB; base64 JSON request cap ~1.5x + 64 KB). Writes are atomic SQLite transactions.
- Not multi-region, not HA, no built-in backup scheduler. Back up the `.sqlite3` file and define legal-hold/retention policy before production use.
