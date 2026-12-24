"""
Thin separate Cloud Evidence Vault / Sigstore Attestation Scaffold (OPP-11).

This module is an OPTIONAL, SEPARATE cloud-side control-plane scaffold for
long-term SBOM / compliance-evidence retention. It intentionally lives outside
the local-first zero-upload scanner:

- The local verifier (`verify_candidates.py --local`) never sends source code
  anywhere. Clients explicitly ingest already-generated evidence artifacts
  (CycloneDX, SPDX, notices, executive summaries, audit reports, VEX) into
  this vault.
- Storage is a single SQLite file plus immutable SHA-256 digests and retention
  metadata. Zero external `pip` dependencies; Python 3.11+ stdlib only.
- Sigstore/Cosign support is a thin scaffold: it builds an unsigned in-toto
  Statement + DSSE envelope and a `cosign attest-blob` command template. It
  does NOT claim a verified Sigstore signature unless an external `cosign`
  binary is run by the operator and its bundle is ingested separately.
- This is a reference scaffold, not a hardened multi-region SaaS. Put it behind
  TLS/auth at your reverse proxy, use strong bearer tokens, and define your
  own backup/retention/legal-hold policies before production use.

CLI:
  python scripts/cloud_vault_scaffold.py serve --config 09_cloud_vault/config.example.json
  python scripts/cloud_vault_scaffold.py ingest --db vault.sqlite3 --file sbom.cdx.json --kind cyclonedx --tenant acme
  python scripts/cloud_vault_scaffold.py list --db vault.sqlite3 --tenant acme
  python scripts/cloud_vault_scaffold.py verify --db vault.sqlite3 --id ev_...
  python scripts/cloud_vault_scaffold.py attest --db vault.sqlite3 --id ev_...
"""

from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import datetime as dt
import hashlib
import hmac
import http.server
import json
import os
import pathlib
import re
import sqlite3
import sys
import urllib.parse
import uuid
from dataclasses import dataclass
from typing import Any, Iterator

OPP_CODE = "OPP-11"
SERVICE_NAME = "shipsafe-cloud-vault-scaffold"
VAULT_SCHEMA_VERSION = "1.0"
DEFAULT_DB_PATH = "evidence_vault.sqlite3"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
DEFAULT_TENANT = "default"
DEFAULT_RETENTION_DAYS = 3650
MAX_ARTIFACT_BYTES = 10 * 1024 * 1024

ALLOWED_ARTIFACT_KINDS: tuple[str, ...] = (
    "cyclonedx",
    "spdx",
    "sbom",
    "notices",
    "exec-summary",
    "executive-summary",
    "audit-report",
    "vex",
    "attestation",
    "provenance",
    "evidence",
)

_DEFAULT_CONTENT_TYPES: dict[str, str] = {
    "cyclonedx": "application/vnd.cyclonedx+json",
    "spdx": "application/spdx+json",
    "sbom": "application/json",
    "notices": "text/plain; charset=utf-8",
    "exec-summary": "text/markdown; charset=utf-8",
    "executive-summary": "text/markdown; charset=utf-8",
    "audit-report": "text/markdown; charset=utf-8",
    "vex": "application/json",
    "attestation": "application/json",
    "provenance": "application/json",
    "evidence": "application/octet-stream",
}

_TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
DEFAULT_PREDICATE_TYPE = "https://cyclonedx.org/bom"
UNSIGNED_SIGNING_MODE = "unsigned_dsse_scaffold"
_ENV_REF_RE = re.compile(
    r"^(?:\$\{([A-Za-z_][A-Za-z0-9_]*)\}|env:([A-Za-z_][A-Za-z0-9_]*))$"
)


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def _iso_z(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_tenant(tenant: str | None) -> str:
    value = str(tenant or "").strip()
    if not _TENANT_RE.match(value):
        raise ValueError(
            "Invalid tenant identifier; use 1-64 chars of letters, digits, '.', '_' or '-'."
        )
    return value


def _resolve_env_ref(value: Any, env: dict[str, str] | None = None) -> str:
    """Resolve `${VAR}` / `env:VAR` token references; literal strings pass through."""
    text = str(value or "")
    match = _ENV_REF_RE.match(text.strip())
    if not match:
        return text
    env_map = os.environ if env is None else env
    return str(env_map.get(match.group(1) or match.group(2) or "", ""))


def normalize_kind(kind: str | None) -> str:
    value = str(kind or "evidence").strip().lower()
    if value not in ALLOWED_ARTIFACT_KINDS:
        raise ValueError(
            f"Unsupported artifact kind '{value}'. Allowed: {', '.join(ALLOWED_ARTIFACT_KINDS)}"
        )
    return value


def sanitize_filename(filename: str | None, fallback: str) -> str:
    raw = str(filename or "").replace("\\", "/").split("/")[-1].strip()
    cleaned = _SAFE_FILENAME_RE.sub("_", raw).strip("._")
    if not cleaned:
        cleaned = fallback
    return cleaned[:160] or "artifact.bin"


@dataclass
class VaultConfig:
    db_path: pathlib.Path = pathlib.Path(DEFAULT_DB_PATH)
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    auth_token: str = ""
    default_tenant: str = DEFAULT_TENANT
    retention_days: int = DEFAULT_RETENTION_DAYS
    max_artifact_bytes: int = MAX_ARTIFACT_BYTES

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "db_path": str(self.db_path),
            "host": self.host,
            "port": self.port,
            "default_tenant": self.default_tenant,
            "retention_days": self.retention_days,
            "max_artifact_bytes": self.max_artifact_bytes,
            "auth_required": bool(self.auth_token),
            "sigstore_mode": UNSIGNED_SIGNING_MODE,
        }


def load_config(config_path: pathlib.Path | None = None) -> VaultConfig:
    """Load JSON config with environment overrides (never commit real tokens)."""
    raw: dict[str, Any] = {}
    if config_path is not None:
        cfg_path = pathlib.Path(config_path)
        if not cfg_path.is_file():
            raise FileNotFoundError(f"Vault config not found: {cfg_path}")
        loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError("Vault config must be a JSON object.")
        raw = loaded

    db_path = pathlib.Path(
        os.environ.get("VAULT_DB_PATH") or raw.get("db_path") or DEFAULT_DB_PATH
    )
    host = str(os.environ.get("VAULT_HOST") or raw.get("host") or DEFAULT_HOST)
    port = int(os.environ.get("VAULT_PORT") or raw.get("port") or DEFAULT_PORT)
    token = str(
        os.environ.get("VAULT_API_TOKEN")
        or _resolve_env_ref(raw.get("auth_token") or raw.get("token") or "")
        or ""
    )
    default_tenant = str(
        os.environ.get("VAULT_DEFAULT_TENANT")
        or raw.get("default_tenant")
        or DEFAULT_TENANT
    )
    retention_days = int(raw.get("retention_days") or DEFAULT_RETENTION_DAYS)
    max_artifact_bytes = int(raw.get("max_artifact_bytes") or MAX_ARTIFACT_BYTES)
    if port < 0 or port > 65535:
        raise ValueError("Vault port must be between 0 and 65535.")
    if retention_days < 1:
        raise ValueError("retention_days must be >= 1.")
    if max_artifact_bytes < 1:
        raise ValueError("max_artifact_bytes must be >= 1.")
    return VaultConfig(
        db_path=db_path,
        host=host,
        port=port,
        auth_token=token,
        default_tenant=default_tenant,
        retention_days=retention_days,
        max_artifact_bytes=max_artifact_bytes,
    )


class EvidenceVault:
    """SQLite-backed immutable evidence artifact store with SHA-256 integrity checks."""

    def __init__(
        self,
        db_path: pathlib.Path | str,
        max_artifact_bytes: int = MAX_ARTIFACT_BYTES,
        retention_days: int = DEFAULT_RETENTION_DAYS,
    ) -> None:
        self.db_path = pathlib.Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_artifact_bytes = int(max_artifact_bytes)
        self.retention_days = int(retention_days)
        self._ensure_schema()

    @contextlib.contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _ensure_schema(self) -> None:
        with self._db() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS evidence (
                    id TEXT PRIMARY KEY,
                    tenant TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    retention_days INTEGER NOT NULL,
                    retention_until TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    content BLOB NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_evidence_tenant_created "
                "ON evidence(tenant, created_at)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS attestations (
                    id TEXT PRIMARY KEY,
                    evidence_id TEXT NOT NULL,
                    tenant TEXT NOT NULL,
                    predicate_type TEXT NOT NULL,
                    signing_mode TEXT NOT NULL,
                    envelope_json TEXT NOT NULL,
                    cosign_command_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_attestations_tenant "
                "ON attestations(tenant, created_at)"
            )

    @staticmethod
    def _row_to_meta(row: sqlite3.Row) -> dict[str, Any]:
        try:
            metadata = json.loads(row["metadata_json"]) if row["metadata_json"] else {}
        except ValueError:
            metadata = {}
        return {
            "id": row["id"],
            "tenant": row["tenant"],
            "kind": row["kind"],
            "filename": row["filename"],
            "content_type": row["content_type"],
            "sha256": row["sha256"],
            "size_bytes": int(row["size_bytes"]),
            "created_at": row["created_at"],
            "retention_days": int(row["retention_days"]),
            "retention_until": row["retention_until"],
            "metadata": metadata,
            "storage": "sqlite",
        }

    def ingest(
        self,
        content: bytes | str,
        *,
        filename: str = "",
        kind: str = "evidence",
        tenant: str = DEFAULT_TENANT,
        content_type: str = "",
        metadata: dict[str, Any] | None = None,
        retention_days: int | None = None,
    ) -> dict[str, Any]:
        """Store an evidence artifact and return immutable digest/retention metadata."""
        if isinstance(content, str):
            data = content.encode("utf-8")
        elif isinstance(content, (bytes, bytearray)):
            data = bytes(content)
        else:
            raise TypeError("content must be bytes or str")
        if not data:
            raise ValueError("Cannot ingest an empty evidence artifact.")
        if len(data) > self.max_artifact_bytes:
            raise ValueError(
                f"Artifact is {len(data)} bytes; max_artifact_bytes is {self.max_artifact_bytes}."
            )
        norm_tenant = normalize_tenant(tenant)
        norm_kind = normalize_kind(kind)
        sha256 = hashlib.sha256(data).hexdigest()
        safe_name = sanitize_filename(filename, f"{norm_kind}-{sha256[:12]}.bin")
        norm_ct = str(
            content_type or _DEFAULT_CONTENT_TYPES.get(norm_kind) or "application/octet-stream"
        ).strip()[:128]
        days = int(retention_days if retention_days is not None else self.retention_days)
        if days < 1:
            raise ValueError("retention_days must be >= 1.")
        meta = metadata if metadata is not None else {}
        if not isinstance(meta, dict):
            raise ValueError("metadata must be a JSON object")
        try:
            meta_json = json.dumps(meta, sort_keys=True, separators=(",", ":"))
        except TypeError as exc:
            raise ValueError(f"metadata is not JSON serializable: {exc}") from None
        if len(meta_json.encode("utf-8")) > 16_384:
            raise ValueError("metadata JSON exceeds 16 KB scaffold limit.")
        now = _utc_now()
        created_at = _iso_z(now)
        retention_until = _iso_z(now + dt.timedelta(days=days))
        evidence_id = f"ev_{uuid.uuid4().hex[:24]}"
        with self._db() as conn:
            conn.execute(
                """
                INSERT INTO evidence (
                    id, tenant, kind, filename, content_type, sha256, size_bytes,
                    created_at, retention_days, retention_until, metadata_json, content
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    norm_tenant,
                    norm_kind,
                    safe_name,
                    norm_ct,
                    sha256,
                    len(data),
                    created_at,
                    days,
                    retention_until,
                    meta_json,
                    sqlite3.Binary(data),
                ),
            )
            row = conn.execute(
                "SELECT * FROM evidence WHERE id = ?", (evidence_id,)
            ).fetchone()
        return self._row_to_meta(row)

    def get(
        self,
        evidence_id: str,
        tenant: str | None = None,
        include_content: bool = False,
    ) -> dict[str, Any] | None:
        norm_tenant = normalize_tenant(tenant) if tenant is not None else None
        with self._db() as conn:
            row = conn.execute(
                "SELECT * FROM evidence WHERE id = ?", (str(evidence_id),)
            ).fetchone()
        if row is None:
            return None
        if norm_tenant is not None and row["tenant"] != norm_tenant:
            return None
        record = self._row_to_meta(row)
        if include_content:
            record["content_base64"] = base64.b64encode(bytes(row["content"])).decode("ascii")
        return record

    def get_raw(
        self, evidence_id: str, tenant: str | None = None
    ) -> tuple[dict[str, Any], bytes] | None:
        norm_tenant = normalize_tenant(tenant) if tenant is not None else None
        with self._db() as conn:
            row = conn.execute(
                "SELECT * FROM evidence WHERE id = ?", (str(evidence_id),)
            ).fetchone()
        if row is None:
            return None
        if norm_tenant is not None and row["tenant"] != norm_tenant:
            return None
        return self._row_to_meta(row), bytes(row["content"])

    def list_records(
        self,
        tenant: str | None = None,
        kind: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant is not None:
            clauses.append("tenant = ?")
            params.append(normalize_tenant(tenant))
        if kind is not None:
            clauses.append("kind = ?")
            params.append(normalize_kind(kind))
        capped = max(1, min(int(limit), 500))
        sql = "SELECT * FROM evidence"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at DESC, id DESC LIMIT ?"
        params.append(capped)
        with self._db() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._row_to_meta(row) for row in rows]

    def verify(self, evidence_id: str, tenant: str | None = None) -> dict[str, Any] | None:
        raw = self.get_raw(evidence_id, tenant=tenant)
        if raw is None:
            return None
        record, content = raw
        actual = hashlib.sha256(content).hexdigest()
        return {
            "id": record["id"],
            "tenant": record["tenant"],
            "expected_sha256": record["sha256"],
            "actual_sha256": actual,
            "size_bytes": len(content),
            "integrity_ok": actual == record["sha256"],
            "verified_at": _iso_z(_utc_now()),
        }

    def stats(self, tenant: str | None = None) -> dict[str, Any]:
        params: list[Any] = []
        where = ""
        if tenant is not None:
            where = " WHERE tenant = ?"
            params.append(normalize_tenant(tenant))
        with self._db() as conn:
            row = conn.execute(
                f"SELECT COUNT(*) AS total, COALESCE(SUM(size_bytes), 0) AS bytes FROM evidence{where}",
                params,
            ).fetchone()
            kind_rows = conn.execute(
                f"SELECT kind, COUNT(*) AS count FROM evidence{where} GROUP BY kind ORDER BY kind",
                params,
            ).fetchall()
            att_row = conn.execute(
                f"SELECT COUNT(*) AS total FROM attestations{where}", params
            ).fetchone()
        return {
            "scope": tenant or "all",
            "artifact_count": int(row["total"]),
            "total_bytes": int(row["bytes"]),
            "by_kind": {r["kind"]: int(r["count"]) for r in kind_rows},
            "attestation_count": int(att_row["total"]),
            "schema_version": VAULT_SCHEMA_VERSION,
        }

    def prune_expired(self, now: dt.datetime | None = None, dry_run: bool = True) -> dict[str, Any]:
        now_iso = _iso_z(now or _utc_now())
        with self._db() as conn:
            rows = conn.execute(
                "SELECT id FROM evidence WHERE retention_until < ?", (now_iso,)
            ).fetchall()
            expired_ids = [r["id"] for r in rows]
            if expired_ids and not dry_run:
                placeholders = ",".join("?" for _ in expired_ids)
                conn.execute(
                    f"DELETE FROM attestations WHERE evidence_id IN ({placeholders})",
                    expired_ids,
                )
                conn.execute(
                    f"DELETE FROM evidence WHERE id IN ({placeholders})",
                    expired_ids,
                )
        return {
            "status": "ok",
            "dry_run": bool(dry_run),
            "now": now_iso,
            "expired_count": len(expired_ids),
            "expired_ids": expired_ids,
        }

    def add_attestation(
        self,
        evidence_id: str,
        tenant: str,
        predicate_type: str,
        cosign_command: list[str],
        envelope: dict[str, Any],
        created_at: str,
    ) -> dict[str, Any]:
        att_id = f"att_{uuid.uuid4().hex[:24]}"
        envelope_json = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
        cmd_json = json.dumps(cosign_command)
        with self._db() as conn:
            conn.execute(
                """
                INSERT INTO attestations (
                    id, evidence_id, tenant, predicate_type, signing_mode,
                    envelope_json, cosign_command_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    att_id,
                    evidence_id,
                    tenant,
                    predicate_type,
                    UNSIGNED_SIGNING_MODE,
                    envelope_json,
                    cmd_json,
                    created_at,
                ),
            )
        return {
            "id": att_id,
            "evidence_id": evidence_id,
            "tenant": tenant,
            "predicate_type": predicate_type,
            "signing_mode": UNSIGNED_SIGNING_MODE,
            "signed": False,
            "envelope": envelope,
            "cosign_command_template": cosign_command,
            "created_at": created_at,
        }

    def list_attestations(
        self,
        tenant: str | None = None,
        evidence_id: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant is not None:
            clauses.append("tenant = ?")
            params.append(normalize_tenant(tenant))
        if evidence_id is not None:
            clauses.append("evidence_id = ?")
            params.append(str(evidence_id))
        sql = "SELECT * FROM attestations"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at DESC, id DESC"
        with self._db() as conn:
            rows = conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            try:
                envelope = json.loads(row["envelope_json"])
            except ValueError:
                envelope = {}
            try:
                cmd = json.loads(row["cosign_command_json"])
            except ValueError:
                cmd = []
            out.append(
                {
                    "id": row["id"],
                    "evidence_id": row["evidence_id"],
                    "tenant": row["tenant"],
                    "predicate_type": row["predicate_type"],
                    "signing_mode": row["signing_mode"],
                    "signed": row["signing_mode"] != UNSIGNED_SIGNING_MODE,
                    "envelope": envelope,
                    "cosign_command_template": cmd,
                    "created_at": row["created_at"],
                }
            )
        return out


# ---------------------------------------------------------------------------
# Sigstore / Cosign attestation scaffold (no network, no binary required)
# ---------------------------------------------------------------------------


def _predicate_from_content(record: dict[str, Any], content: bytes) -> Any:
    if record.get("kind") in ("cyclonedx", "spdx", "sbom", "vex", "attestation", "provenance") or str(
        record.get("content_type") or ""
    ).startswith("application/json"):
        try:
            parsed = json.loads(content.decode("utf-8"))
            if isinstance(parsed, (dict, list)):
                return parsed
        except (ValueError, UnicodeDecodeError):
            pass
    return {
        "artifact_sha256": record["sha256"],
        "kind": record["kind"],
        "filename": record["filename"],
        "size_bytes": record["size_bytes"],
        "metadata": record.get("metadata") or {},
    }


def build_in_toto_statement(
    record: dict[str, Any],
    content: bytes,
    predicate_type: str = DEFAULT_PREDICATE_TYPE,
) -> dict[str, Any]:
    """Build an in-toto v1 Statement for a stored evidence artifact."""
    return {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": [
            {
                "name": str(record.get("filename") or record.get("id") or "artifact"),
                "digest": {"sha256": str(record.get("sha256") or "")},
            }
        ],
        "predicateType": str(predicate_type or DEFAULT_PREDICATE_TYPE),
        "predicate": _predicate_from_content(record, content),
    }


def build_dsse_envelope(statement: dict[str, Any]) -> dict[str, Any]:
    """Return an UNSIGNED DSSE envelope scaffold ready for external signing."""
    payload = base64.b64encode(
        json.dumps(statement, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    return {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": payload,
        "signatures": [],
    }


def build_cosign_attest_command(
    predicate_path: str | pathlib.Path,
    artifact_path: str | pathlib.Path,
    predicate_type: str = DEFAULT_PREDICATE_TYPE,
    cosign_binary: str = "cosign",
) -> list[str]:
    """Return a `cosign attest-blob` argv template (never executed by this module)."""
    return [
        str(cosign_binary),
        "attest-blob",
        "--predicate",
        str(predicate_path),
        "--type",
        str(predicate_type),
        str(artifact_path),
    ]


def create_attestation(
    vault: EvidenceVault,
    evidence_id: str,
    *,
    tenant: str | None = None,
    predicate_type: str = DEFAULT_PREDICATE_TYPE,
    cosign_binary: str = "cosign",
    persist: bool = True,
) -> dict[str, Any] | None:
    """Create an unsigned in-toto/DSSE attestation scaffold for stored evidence."""
    raw = vault.get_raw(evidence_id, tenant=tenant)
    if raw is None:
        return None
    record, content = raw
    statement = build_in_toto_statement(record, content, predicate_type=predicate_type)
    envelope = build_dsse_envelope(statement)
    cosign_cmd = build_cosign_attest_command(
        predicate_path="<predicate-or-sbom.json>",
        artifact_path=f"<artifact:{record['filename']}>",
        predicate_type=predicate_type,
        cosign_binary=cosign_binary,
    )
    created_at = _iso_z(_utc_now())
    if not persist:
        return {
            "id": "",
            "evidence_id": record["id"],
            "tenant": record["tenant"],
            "predicate_type": predicate_type,
            "signing_mode": UNSIGNED_SIGNING_MODE,
            "signed": False,
            "envelope": envelope,
            "cosign_command_template": cosign_cmd,
            "created_at": created_at,
        }
    return vault.add_attestation(
        evidence_id=record["id"],
        tenant=record["tenant"],
        predicate_type=predicate_type,
        cosign_command=cosign_cmd,
        envelope=envelope,
        created_at=created_at,
    )


# ---------------------------------------------------------------------------
# Stdlib HTTP service scaffold
# ---------------------------------------------------------------------------


class VaultHttpServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    vault: EvidenceVault
    config: VaultConfig
    max_request_bytes: int


class VaultRequestHandler(http.server.BaseHTTPRequestHandler):
    server_version = "ShipSafeCloudVaultScaffold/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(
        self, status: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None
    ) -> None:
        body = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(
        self, status: int, message: str, code: str = "error", extra_headers: dict[str, str] | None = None
    ) -> None:
        self._send_json(status, {"status": "error", "code": code, "message": message}, extra_headers)

    def _authorized(self) -> bool:
        token = str(self.server.config.auth_token or "")
        header = self.headers.get("Authorization", "")
        if not token or not header.startswith("Bearer "):
            return False
        provided = header[len("Bearer "):].strip()
        return hmac.compare_digest(provided, token)

    def _require_auth(self) -> bool:
        if self._authorized():
            return True
        self._send_error_json(
            401,
            "Missing or invalid bearer token (set Authorization: Bearer <VAULT_API_TOKEN>).",
            "unauthorized",
            {"WWW-Authenticate": "Bearer"},
        )
        return False

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length") or "0"
        try:
            length = int(raw_len)
        except ValueError:
            raise ValueError("Invalid Content-Length header.") from None
        if length < 0:
            raise ValueError("Invalid Content-Length header.")
        if length > self.server.max_request_bytes:
            raise ValueError("Request body exceeds scaffold request-size limit.")
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        if len(raw) > self.server.max_request_bytes:
            raise ValueError("Request body exceeds scaffold request-size limit.")
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError(f"Invalid JSON body: {exc}") from None
        if not isinstance(parsed, dict):
            raise ValueError("JSON body must be an object.")
        return parsed

    def _query(self, parsed: urllib.parse.ParseResult) -> dict[str, list[str]]:
        return urllib.parse.parse_qs(parsed.query, keep_blank_values=False)

    def _tenant_for_request(
        self, query: dict[str, list[str]], body: dict[str, Any] | None = None
    ) -> str:
        value = ""
        if body and body.get("tenant"):
            value = str(body["tenant"])
        elif query.get("tenant"):
            value = str(query["tenant"][0])
        elif self.headers.get("X-Vault-Tenant"):
            value = str(self.headers.get("X-Vault-Tenant"))
        else:
            value = str(self.server.config.default_tenant)
        return normalize_tenant(value)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = self._query(parsed)
        if path == "/healthz":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": SERVICE_NAME,
                    "opp": OPP_CODE,
                    "schema_version": VAULT_SCHEMA_VERSION,
                    "storage": "sqlite",
                    "auth_required": bool(self.server.config.auth_token),
                    "source_upload": False,
                    "sigstore_mode": UNSIGNED_SIGNING_MODE,
                    "time": _iso_z(_utc_now()),
                },
            )
            return
        if not self._require_auth():
            return
        try:
            if path == "/v1/evidence":
                tenant = self._tenant_for_request(query)
                kind = query.get("kind", [None])[0]
                limit = int(query.get("limit", ["100"])[0])
                records = self.server.vault.list_records(
                    tenant=tenant, kind=kind, limit=limit
                )
                self._send_json(200, {"status": "ok", "tenant": tenant, "count": len(records), "records": records})
                return
            parts = [p for p in path.split("/") if p]
            if len(parts) >= 3 and parts[0] == "v1" and parts[1] == "evidence":
                evidence_id = urllib.parse.unquote(parts[2])
                tenant = self._tenant_for_request(query)
                if len(parts) == 3:
                    record = self.server.vault.get(evidence_id, tenant=tenant)
                    if record is None:
                        self._send_error_json(404, "Evidence record not found for tenant.", "not_found")
                        return
                    self._send_json(200, {"status": "ok", "record": record})
                    return
                if len(parts) == 4 and parts[3] == "content":
                    raw = self.server.vault.get_raw(evidence_id, tenant=tenant)
                    if raw is None:
                        self._send_error_json(404, "Evidence record not found for tenant.", "not_found")
                        return
                    record, content = raw
                    self.send_response(200)
                    self.send_header("Content-Type", record["content_type"])
                    self.send_header("Content-Length", str(len(content)))
                    self.send_header("X-Evidence-Id", record["id"])
                    self.send_header("X-Evidence-SHA256", record["sha256"])
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(content)
                    return
                if len(parts) == 4 and parts[3] == "verify":
                    verify_res = self.server.vault.verify(evidence_id, tenant=tenant)
                    if verify_res is None:
                        self._send_error_json(404, "Evidence record not found for tenant.", "not_found")
                        return
                    self._send_json(200, {"status": "ok", "verification": verify_res})
                    return
            if path == "/v1/attestations":
                tenant = self._tenant_for_request(query)
                evidence_filter = query.get("evidence_id", [None])[0]
                rows = self.server.vault.list_attestations(
                    tenant=tenant, evidence_id=evidence_filter
                )
                self._send_json(200, {"status": "ok", "tenant": tenant, "count": len(rows), "attestations": rows})
                return
            if path == "/v1/stats":
                tenant = self._tenant_for_request(query)
                self._send_json(200, {"status": "ok", "stats": self.server.vault.stats(tenant=tenant)})
                return
            self._send_error_json(404, "Unknown vault endpoint.", "not_found")
        except ValueError as exc:
            self._send_error_json(400, str(exc), "bad_request")
        except sqlite3.Error as exc:
            self._send_error_json(500, f"Vault storage error: {exc}", "storage_error")

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = self._query(parsed)
        if not self._require_auth():
            return
        try:
            body = self._read_json_body()
            if path == "/v1/evidence":
                if "content_base64" not in body:
                    raise ValueError("content_base64 is required.")
                try:
                    content = base64.b64decode(
                        str(body["content_base64"]), validate=True
                    )
                except (binascii.Error, ValueError):
                    raise ValueError("content_base64 is not valid base64.") from None
                tenant = self._tenant_for_request(query, body)
                record = self.server.vault.ingest(
                    content,
                    filename=str(body.get("filename") or ""),
                    kind=str(body.get("kind") or "evidence"),
                    tenant=tenant,
                    content_type=str(body.get("content_type") or ""),
                    metadata=body.get("metadata") if isinstance(body.get("metadata"), dict) else None,
                    retention_days=(
                        int(body["retention_days"])
                        if body.get("retention_days") is not None
                        else None
                    ),
                )
                self._send_json(201, {"status": "ok", "record": record})
                return
            parts = [p for p in path.split("/") if p]
            if (
                len(parts) == 4
                and parts[0] == "v1"
                and parts[1] == "evidence"
                and parts[3] == "attest"
            ):
                evidence_id = urllib.parse.unquote(parts[2])
                tenant = self._tenant_for_request(query, body)
                predicate_type = str(body.get("predicate_type") or DEFAULT_PREDICATE_TYPE)
                att = create_attestation(
                    self.server.vault,
                    evidence_id,
                    tenant=tenant,
                    predicate_type=predicate_type,
                    cosign_binary=str(body.get("cosign_binary") or "cosign"),
                )
                if att is None:
                    self._send_error_json(404, "Evidence record not found for tenant.", "not_found")
                    return
                self._send_json(201, {"status": "ok", "attestation": att})
                return
            self._send_error_json(404, "Unknown vault endpoint.", "not_found")
        except ValueError as exc:
            self._send_error_json(400, str(exc), "bad_request")
        except sqlite3.Error as exc:
            self._send_error_json(500, f"Vault storage error: {exc}", "storage_error")


def build_vault_server(
    config: VaultConfig,
    host: str | None = None,
    port: int | None = None,
) -> VaultHttpServer:
    """Create (but do not start) a threaded stdlib HTTP vault server."""
    if not config.auth_token:
        raise ValueError(
            "A non-empty bearer token is required: set VAULT_API_TOKEN, config auth_token, or --token."
        )
    bind_host = host if host is not None else config.host
    bind_port = int(port if port is not None else config.port)
    vault = EvidenceVault(
        config.db_path,
        max_artifact_bytes=config.max_artifact_bytes,
        retention_days=config.retention_days,
    )
    server = VaultHttpServer((bind_host, bind_port), VaultRequestHandler)
    server.vault = vault
    server.config = config
    server.max_request_bytes = int(config.max_artifact_bytes * 1.5) + 65_536
    return server


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _apply_cli_config_overrides(args: argparse.Namespace) -> VaultConfig:
    config = load_config(getattr(args, "config", None))
    if getattr(args, "db", None):
        config.db_path = pathlib.Path(args.db)
    if getattr(args, "host", None):
        config.host = str(args.host)
    if getattr(args, "port", None) is not None:
        config.port = int(args.port)
    if getattr(args, "token", None):
        config.auth_token = str(args.token)
    if getattr(args, "tenant", None):
        config.default_tenant = str(args.tenant)
    if getattr(args, "retention_days", None) is not None:
        config.retention_days = int(args.retention_days)
    return config


def _parse_metadata_pairs(pairs: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for pair in pairs or []:
        key, sep, value = pair.partition("=")
        if not sep or not key.strip():
            raise ValueError(f"metadata must use key=value form: {pair!r}")
        out[key.strip()] = value.strip()
    return out


def _vault_from_args(args: argparse.Namespace) -> tuple[VaultConfig, EvidenceVault]:
    config = _apply_cli_config_overrides(args)
    return config, EvidenceVault(
        config.db_path,
        max_artifact_bytes=config.max_artifact_bytes,
        retention_days=config.retention_days,
    )


def _cmd_serve(args: argparse.Namespace) -> int:
    config = _apply_cli_config_overrides(args)
    server = build_vault_server(config, host=config.host, port=config.port)
    host, port = server.server_address[:2]
    print(
        json.dumps(
            {
                "status": "ok",
                "event": "listening",
                "service": SERVICE_NAME,
                "host": host,
                "port": port,
                "auth_required": True,
                "source_upload": False,
                "sigstore_mode": UNSIGNED_SIGNING_MODE,
            },
            indent=2,
        ),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _cmd_ingest(args: argparse.Namespace) -> int:
    _, vault = _vault_from_args(args)
    data = pathlib.Path(args.file).read_bytes()
    record = vault.ingest(
        data,
        filename=args.filename or pathlib.Path(args.file).name,
        kind=args.kind,
        tenant=args.tenant or args.default_tenant,
        content_type=args.content_type or "",
        metadata=_parse_metadata_pairs(args.metadata),
        retention_days=args.retention or None,
    )
    print(json.dumps({"status": "ok", "record": record}, indent=2))
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    _, vault = _vault_from_args(args)
    records = vault.list_records(
        tenant=args.tenant or args.default_tenant,
        kind=args.kind,
        limit=args.limit,
    )
    print(json.dumps({"status": "ok", "count": len(records), "records": records}, indent=2))
    return 0


def _cmd_get(args: argparse.Namespace) -> int:
    _, vault = _vault_from_args(args)
    raw = vault.get_raw(args.id, tenant=args.tenant or None)
    if raw is None:
        print(json.dumps({"status": "error", "code": "not_found", "message": "Evidence not found."}))
        return 2
    record, content = raw
    if args.out:
        out_path = pathlib.Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(content)
        print(
            json.dumps(
                {"status": "ok", "record": record, "written": str(out_path)},
                indent=2,
            )
        )
    else:
        payload = {"status": "ok", "record": record}
        print(json.dumps(payload, indent=2))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    _, vault = _vault_from_args(args)
    result = vault.verify(args.id, tenant=args.tenant or None)
    if result is None:
        print(json.dumps({"status": "error", "code": "not_found", "message": "Evidence not found."}))
        return 2
    print(json.dumps({"status": "ok", "verification": result}, indent=2))
    return 0 if result["integrity_ok"] else 3


def _cmd_attest(args: argparse.Namespace) -> int:
    _, vault = _vault_from_args(args)
    att = create_attestation(
        vault,
        args.id,
        tenant=args.tenant or None,
        predicate_type=args.predicate_type,
        cosign_binary=args.cosign_binary,
        persist=not args.no_persist,
    )
    if att is None:
        print(json.dumps({"status": "error", "code": "not_found", "message": "Evidence not found."}))
        return 2
    print(json.dumps({"status": "ok", "attestation": att}, indent=2))
    return 0


def _cmd_stats(args: argparse.Namespace) -> int:
    _, vault = _vault_from_args(args)
    stats = vault.stats(tenant=args.tenant or None)
    print(json.dumps({"status": "ok", "stats": stats}, indent=2))
    return 0


def _add_shared_options(
    target: argparse.ArgumentParser, *, top_level: bool = False
) -> None:
    """Allow shared flags both before and after the subcommand."""
    absent = None if top_level else argparse.SUPPRESS
    target.add_argument("--config", type=pathlib.Path, default=absent, help="Optional JSON config path")
    target.add_argument("--db", type=pathlib.Path, default=absent, help="SQLite vault DB path")
    target.add_argument(
        "--token", default=absent, help="Bearer token override (prefer VAULT_API_TOKEN)"
    )
    target.add_argument("--tenant", default=absent, help="Tenant override / default tenant")
    target.add_argument(
        "--retention-days", type=int, default=absent, help="Default retention days"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "ShipSafe OPP-11 thin separate Cloud Evidence Vault / Sigstore scaffold "
            "(stdlib-only SQLite + unsigned in-toto/DSSE envelope builder)."
        )
    )
    _add_shared_options(parser, top_level=True)
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the stdlib HTTP vault service")
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    _add_shared_options(p_serve)
    p_serve.set_defaults(func=_cmd_serve)

    p_ingest = sub.add_parser("ingest", help="Ingest an evidence artifact into the vault")
    p_ingest.add_argument("--file", required=True, help="Path to local evidence artifact")
    p_ingest.add_argument("--kind", default="evidence", help="Artifact kind (cyclonedx, spdx, notices, ...)")
    p_ingest.add_argument("--filename", default="", help="Stored filename override")
    p_ingest.add_argument("--content-type", default="", help="Stored MIME type override")
    p_ingest.add_argument("--retention", type=int, default=None, help="Retention days override")
    p_ingest.add_argument("--metadata", action="append", default=[], help="Metadata key=value (repeatable)")
    _add_shared_options(p_ingest)
    p_ingest.set_defaults(func=_cmd_ingest)

    p_list = sub.add_parser("list", help="List evidence metadata")
    p_list.add_argument("--kind", default=None)
    p_list.add_argument("--limit", type=int, default=100)
    _add_shared_options(p_list)
    p_list.set_defaults(func=_cmd_list)

    p_get = sub.add_parser("get", help="Fetch evidence metadata or write artifact content")
    p_get.add_argument("--id", required=True)
    p_get.add_argument("--out", default=None)
    _add_shared_options(p_get)
    p_get.set_defaults(func=_cmd_get)

    p_verify = sub.add_parser("verify", help="Verify stored artifact SHA-256 integrity")
    p_verify.add_argument("--id", required=True)
    _add_shared_options(p_verify)
    p_verify.set_defaults(func=_cmd_verify)

    p_attest = sub.add_parser("attest", help="Build an unsigned in-toto/DSSE attestation scaffold")
    p_attest.add_argument("--id", required=True)
    p_attest.add_argument("--predicate-type", default=DEFAULT_PREDICATE_TYPE)
    p_attest.add_argument("--cosign-binary", default="cosign")
    p_attest.add_argument("--no-persist", action="store_true")
    _add_shared_options(p_attest)
    p_attest.set_defaults(func=_cmd_attest)

    p_stats = sub.add_parser("stats", help="Show vault stats")
    _add_shared_options(p_stats)
    p_stats.set_defaults(func=_cmd_stats)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.tenant is not None and args.command != "serve":
            args.tenant = normalize_tenant(args.tenant)
        return int(args.func(args))
    except (ValueError, FileNotFoundError, OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"status": "error", "code": "cli_error", "message": str(exc)}, indent=2))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
