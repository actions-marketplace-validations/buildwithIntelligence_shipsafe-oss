"""
ShipSafe Reference Folder-as-an-Agent One-Command Orchestrator.

Runs the full deterministic, local-first agent loop in one stdlib command:

  1. Scan target + agent-folder instructions with the OPP-13 prompt-injection scanner.
  2. Run the local compliance audit with OSV.dev + CISA KEV, curated safe replacements,
     CycloneDX 1.7 (+ VEX), SPDX 3.0.1, executive summary (Markdown + HTML), verbatim
     third-party notices, and a Markdown audit report.
  3. Write a machine-readable REPLACEMENTS.json decision file.
  4. Optionally ingest evidence into the separate OPP-11 SQLite vault and emit an
     UNSIGNED in-toto/DSSE attestation scaffold (never claims a verified signature).
  5. Validate the agent folder structure, manifest hashes, and instruction safety.

Zero external dependencies; Python 3.11+ standard library only. The local audit
never uploads source code. Stdout is a single JSON summary for deterministic
automation.

CLI:
  python -B scripts/run_agent_loop.py --target C:\\path\\to\\repo --out-dir C:\\temp\\ship-out
  python -B scripts/run_agent_loop.py --target C:\\path\\to\\repo --out-dir C:\\temp\\ship-out \\
      --policy eu-cra-2027 --vault-db C:\\temp\\ship-out\\vault.sqlite3 --tenant acme
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import sys
import time
from typing import Any

from disclaimer import SHORT_DISCLAIMER

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

WORKSPACE_ROOT = SCRIPTS_DIR.parent
DEFAULT_REFERENCE_FOLDER = WORKSPACE_ROOT / "examples" / "reference_shipsafe_agent"
DEFAULT_OUT_DIR = WORKSPACE_ROOT / "logs" / "reference-agent-run"
POLICY_CHOICES = ("default", "eu-cra-2027", "strict-ma-diligence", "agency-handoff")

ARTIFACT_FILENAMES: dict[str, str] = {
    "instruction_scan": "INSTRUCTION_SCAN.json",
    "cyclonedx_1_7_vex": "shipsafe-sbom.cdx.json",
    "spdx_3_0_1": "shipsafe-sbom.spdx.json",
    "exec_summary_md": "EXEC_SUMMARY.md",
    "exec_summary_html": "EXEC_SUMMARY.html",
    "third_party_notices": "THIRD_PARTY_NOTICES.txt",
    "compliance_audit_report": "COMPLIANCE_AUDIT_REPORT.md",
    "replacements": "REPLACEMENTS.json",
    "vault_receipt": "VAULT_RECEIPT.json",
    "run_summary": "RUN_SUMMARY.json",
}


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_json(path: pathlib.Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _artifact_record(path: pathlib.Path) -> dict[str, Any]:
    data = path.read_bytes()
    return {
        "path": str(path),
        "filename": path.name,
        "bytes": len(data),
        "sha256": _sha256_bytes(data),
    }


def _summary_instruction_scan(scan: dict[str, Any]) -> dict[str, Any]:
    return {
        "verdict": str(scan.get("verdict") or "NOT_SCANNED"),
        "files_scanned": list(scan.get("files_scanned") or []),
        "files_scanned_count": len(scan.get("files_scanned") or []),
        "findings_count": len(scan.get("findings") or []),
        "severity_counts": dict(scan.get("severity_counts") or {}),
        "rule_counts": dict(scan.get("rule_counts") or {}),
        "highest_severity": str(scan.get("highest_severity") or "none"),
        "malicious": bool(scan.get("malicious")),
    }


def _build_replacements_payload(result: dict[str, Any], policy: str) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    for key, status in (("blocked_dependencies", "BLOCKED"), ("caution_dependencies", "CAUTION")):
        for dep in result.get(key) or []:
            if not isinstance(dep, dict):
                continue
            reps = dep.get("safe_replacements") or []
            entries.append(
                {
                    "status": status,
                    "ecosystem": str(dep.get("ecosystem") or ""),
                    "package": str(dep.get("package") or ""),
                    "detected_license": str(dep.get("license") or ""),
                    "source": str(dep.get("source") or ""),
                    "safe_replacements": reps if isinstance(reps, list) else [],
                    "replacement_count": len(reps) if isinstance(reps, list) else 0,
                }
            )
    return {
        "schema_version": "1.0",
        "generated_at": _utc_now_iso(),
        "target": str(result.get("full_name") or "local-target"),
        "policy_preset": policy,
        "entries": entries,
        "entries_count": len(entries),
        "swaps_count": sum(int(e.get("replacement_count") or 0) for e in entries),
        "note": (
            "Curated permissive replacements are starting points; verify API compatibility "
            "and licensing for the intended use case before adopting."
        ),
    }


def _next_action(
    legal_status: str,
    osv_vuln_count: int | None,
    osv_kev_count: int | None,
    unresolved_count: int,
    instruction_verdict: str,
) -> str:
    if instruction_verdict == "BLOCKED_MALICIOUS_AGENT_INSTRUCTIONS":
        return "STOP_DO_NOT_TRUST_REPOSITORY_INSTRUCTIONS"
    if str(legal_status).startswith("BLOCKED_"):
        return "STOP_AND_ESCALATE_BLOCKED_FINDING"
    if (osv_kev_count or 0) > 0:
        return "STOP_AND_ESCALATE_CISA_KEV_HIT"
    if (
        str(legal_status).startswith("CAUTION_")
        or instruction_verdict != "SAFE_AGENT_INSTRUCTIONS"
        or (osv_vuln_count or 0) > 0
        or unresolved_count > 0
    ):
        return "PAUSE_FOR_HUMAN_REVIEW"
    return "PROCEED_WITH_STANDARD_ATTRIBUTION"


def _write_instruction_scan(
    out_dir: pathlib.Path,
    target: pathlib.Path,
    folder: pathlib.Path,
    target_scan: dict[str, Any],
    folder_scan: dict[str, Any] | None,
) -> pathlib.Path:
    payload = {
        "schema_version": "1.0",
        "generated_at": _utc_now_iso(),
        "opp": "OPP-13",
        "target": str(target),
        "target_scan": target_scan,
        "target_summary": _summary_instruction_scan(target_scan),
        "agent_folder": str(folder),
        "agent_folder_scan": folder_scan,
        "agent_folder_summary": (
            _summary_instruction_scan(folder_scan) if folder_scan is not None else None
        ),
    }
    path = out_dir / ARTIFACT_FILENAMES["instruction_scan"]
    _write_json(path, payload)
    return path


def _ingest_vault_evidence(
    out_dir: pathlib.Path,
    artifacts: dict[str, pathlib.Path],
    vault_db: pathlib.Path | str,
    tenant: str,
    retention_days: int,
    target: pathlib.Path,
    policy: str,
    audit_summary: dict[str, Any],
) -> dict[str, Any]:
    try:
        import cloud_vault_scaffold as vault_mod
    except ImportError as exc:  # pragma: no cover - only if private module excluded
        raise RuntimeError(
            "Optional vault requested but cloud_vault_scaffold.py is not available in this bundle."
        ) from exc

    vault_path = pathlib.Path(vault_db).expanduser().resolve()
    norm_tenant = vault_mod.normalize_tenant(tenant)
    vault = vault_mod.EvidenceVault(vault_path, retention_days=max(1, int(retention_days)))
    specs = (
        ("cyclonedx_1_7_vex", "cyclonedx"),
        ("spdx_3_0_1", "spdx"),
        ("third_party_notices", "notices"),
        ("exec_summary_md", "exec-summary"),
        ("compliance_audit_report", "audit-report"),
        ("instruction_scan", "evidence"),
        ("replacements", "evidence"),
    )
    metadata = {
        "source": "shipsafe_run_agent_loop",
        "target": target.name,
        "policy_preset": policy,
        "legal_status": audit_summary.get("legal_status"),
        "osv_vuln_count": audit_summary.get("osv_vuln_count"),
        "osv_kev_count": audit_summary.get("osv_kev_count"),
    }
    ingested: list[dict[str, Any]] = []
    for key, kind in specs:
        path = artifacts[key]
        data = path.read_bytes()
        record = vault.ingest(
            data,
            filename=path.name,
            kind=kind,
            tenant=norm_tenant,
            metadata=metadata,
            retention_days=retention_days,
        )
        verification = vault.verify(record["id"], tenant=norm_tenant)
        ingested.append(
            {
                "artifact": key,
                "kind": kind,
                "filename": path.name,
                "evidence_id": record["id"],
                "sha256": record["sha256"],
                "size_bytes": record["size_bytes"],
                "retention_until": record["retention_until"],
                "integrity_ok": bool(verification and verification.get("integrity_ok")),
            }
        )

    cdx_record = ingested[0]
    attestation = vault_mod.create_attestation(
        vault,
        cdx_record["evidence_id"],
        tenant=norm_tenant,
        persist=True,
    )
    if attestation is None:
        raise RuntimeError("Vault attestation scaffold could not locate the ingested CycloneDX record.")
    stats = vault.stats(tenant=norm_tenant)
    receipt = {
        "schema_version": "1.0",
        "generated_at": _utc_now_iso(),
        "opp": vault_mod.OPP_CODE,
        "service": vault_mod.SERVICE_NAME,
        "db_path": str(vault_path),
        "tenant": norm_tenant,
        "source_upload": False,
        "ingested_count": len(ingested),
        "ingested": ingested,
        "attestation": attestation,
        "signing_mode": vault_mod.UNSIGNED_SIGNING_MODE,
        "signed": False,
        "signature_note": (
            "Unsigned in-toto/DSSE scaffold only; no verified Sigstore signature is claimed. "
            "Run external cosign signing/verification if required."
        ),
        "vault_stats": stats,
    }
    receipt_path = out_dir / ARTIFACT_FILENAMES["vault_receipt"]
    _write_json(receipt_path, receipt)
    return {
        "status": "ok",
        "db_path": str(vault_path),
        "tenant": norm_tenant,
        "ingested_count": len(ingested),
        "integrity_all_ok": all(bool(item["integrity_ok"]) for item in ingested),
        "artifact_ids": {item["artifact"]: item["evidence_id"] for item in ingested},
        "attestation": {
            "id": attestation.get("id"),
            "evidence_id": attestation.get("evidence_id"),
            "predicate_type": attestation.get("predicate_type"),
            "signing_mode": attestation.get("signing_mode"),
            "signed": bool(attestation.get("signed")),
            "cosign_command_template": attestation.get("cosign_command_template"),
        },
        "signing_mode": vault_mod.UNSIGNED_SIGNING_MODE,
        "signed": False,
        "receipt_written": str(receipt_path),
        "vault_stats": stats,
    }


def run_agent_loop(
    target: pathlib.Path | str,
    out_dir: pathlib.Path | str,
    *,
    policy: str = "eu-cra-2027",
    offline: bool = False,
    folder: pathlib.Path | str | None = None,
    vault_db: pathlib.Path | str | None = None,
    tenant: str = "default",
    retention_days: int = 3650,
    brand_name: str = "",
    check_slopsquatting: bool = False,
    fail_on_blocked: bool = False,
    fail_on_caution: bool = False,
    max_registry_checks: int = 150,
) -> dict[str, Any]:
    """Run the complete Reference Folder-as-an-Agent loop and return a JSON-safe summary."""
    started_at = _utc_now_iso()
    t0 = time.perf_counter()
    target_path = pathlib.Path(target).expanduser().resolve()
    out_path = pathlib.Path(out_dir).expanduser().resolve()
    folder_path = (
        pathlib.Path(folder).expanduser().resolve()
        if folder is not None
        else DEFAULT_REFERENCE_FOLDER.resolve()
    )
    if policy not in POLICY_CHOICES:
        raise ValueError(f"Invalid policy preset: {policy}. Choose from {', '.join(POLICY_CHOICES)}")
    if not target_path.exists():
        raise FileNotFoundError(f"Target not found: {target_path}")
    if not folder_path.is_dir():
        raise FileNotFoundError(f"Agent folder not found: {folder_path}")
    out_path.mkdir(parents=True, exist_ok=True)

    import agent_folder_blueprint as blueprint
    import agent_instruction_scanner as scanner
    import verify_candidates as verifier

    # 1. Scan untrusted target instructions and the reference agent folder.
    target_scan = scanner.scan_agent_instruction_files(target_path)
    folder_scan = scanner.scan_agent_instruction_files(folder_path)
    instruction_scan_path = _write_instruction_scan(
        out_path, target_path, folder_path, target_scan, folder_scan
    )
    target_summary = _summary_instruction_scan(target_scan)
    folder_scan_summary = _summary_instruction_scan(folder_scan)

    if target_summary["verdict"] == "BLOCKED_MALICIOUS_AGENT_INSTRUCTIONS" or folder_scan_summary[
        "verdict"
    ] == "BLOCKED_MALICIOUS_AGENT_INSTRUCTIONS":
        blocked_source = (
            "target" if target_summary["verdict"] == "BLOCKED_MALICIOUS_AGENT_INSTRUCTIONS" else "agent_folder"
        )
        elapsed = round(time.perf_counter() - t0, 3)
        summary = {
            "status": "blocked_malicious_instructions",
            "exit_code": 2,
            "loop": "reference_shipsafe_agent",
            "target": str(target_path),
            "out_dir": str(out_path),
            "folder": str(folder_path),
            "policy_preset": policy,
            "offline": bool(offline),
            "started_at": started_at,
            "elapsed_seconds": elapsed,
            "blocked_source": blocked_source,
            "instruction_scan": {
                "target": target_summary,
                "agent_folder": folder_scan_summary,
                "written": str(instruction_scan_path),
            },
            "next_action": "STOP_DO_NOT_TRUST_REPOSITORY_INSTRUCTIONS",
            "human_escalation_required": True,
            "artifacts": {"instruction_scan": _artifact_record(instruction_scan_path)},
            "disclaimer": SHORT_DISCLAIMER,
        }
        _write_json(out_path / ARTIFACT_FILENAMES["run_summary"], summary)
        return summary

    # 2. Run local audit + OSV/KEV + CycloneDX 1.7/VEX + SPDX 3.0.1 + exec summary + notices.
    artifacts: dict[str, pathlib.Path] = {
        "instruction_scan": instruction_scan_path,
        "cyclonedx_1_7_vex": out_path / ARTIFACT_FILENAMES["cyclonedx_1_7_vex"],
        "spdx_3_0_1": out_path / ARTIFACT_FILENAMES["spdx_3_0_1"],
        "exec_summary_md": out_path / ARTIFACT_FILENAMES["exec_summary_md"],
        "exec_summary_html": out_path / ARTIFACT_FILENAMES["exec_summary_html"],
        "third_party_notices": out_path / ARTIFACT_FILENAMES["third_party_notices"],
        "compliance_audit_report": out_path / ARTIFACT_FILENAMES["compliance_audit_report"],
        "replacements": out_path / ARTIFACT_FILENAMES["replacements"],
    }
    audit_t0 = time.perf_counter()
    result = verifier.audit_local_target(
        target_path,
        check_registries=not offline,
        emit_report=artifacts["compliance_audit_report"],
        max_registry_checks=max(0, int(max_registry_checks)),
        emit_cyclonedx=artifacts["cyclonedx_1_7_vex"],
        emit_spdx=artifacts["spdx_3_0_1"],
        emit_notices=artifacts["third_party_notices"],
        emit_exec_summary=artifacts["exec_summary_md"],
        brand_name=brand_name,
        policy=policy,
        check_slopsquatting=check_slopsquatting,
        cyclonedx_version="1.7",
        spdx_version="3.0.1",
    )
    audit_elapsed = round(time.perf_counter() - audit_t0, 3)

    cdx_doc = json.loads(artifacts["cyclonedx_1_7_vex"].read_text(encoding="utf-8"))
    vex_vulns = cdx_doc.get("vulnerabilities") or []
    spdx_doc = json.loads(artifacts["spdx_3_0_1"].read_text(encoding="utf-8"))

    # 3. Write curated replacement decisions for blocked / caution dependencies.
    replacements_payload = _build_replacements_payload(result, policy)
    _write_json(artifacts["replacements"], replacements_payload)

    blocked_count = len(result.get("blocked_dependencies") or [])
    caution_count = len(result.get("caution_dependencies") or [])
    unresolved_count = len(result.get("unresolved_dependencies") or [])
    osv_vuln_count = result.get("osv_vuln_count")
    osv_kev_count = result.get("osv_kev_count")
    audit_summary = {
        "legal_status": str(result.get("legal_status") or "UNKNOWN"),
        "legal_reasons": list(result.get("legal_reasons") or []),
        "policy_preset": policy,
        "osv_status": str(result.get("osv_status") or "not run"),
        "osv_checked_count": int(result.get("osv_checked_count") or 0),
        "osv_vuln_count": osv_vuln_count,
        "osv_kev_count": osv_kev_count,
        "kev_status": str(result.get("kev_status") or "not run"),
        "runtime_dep_count": int(result.get("runtime_dep_count") or 0),
        "transitive_dep_count": int(result.get("transitive_dep_count") or 0),
        "lockfiles_parsed": list(result.get("lockfiles_parsed") or []),
        "registry_deps_checked": int(result.get("registry_deps_checked") or 0),
        "blocked_count": blocked_count,
        "caution_count": caution_count,
        "unresolved_count": unresolved_count,
        "dockerfiles_analyzed": len(result.get("dockerfile_analysis") or []),
        "compose_files_analyzed": len(result.get("docker_compose_analysis") or []),
        "infra_findings_count": len(result.get("infra_findings") or []),
        "terraform_provider_count": len((result.get("terraform_analysis") or {}).get("providers") or []),
        "terraform_module_count": len((result.get("terraform_analysis") or {}).get("modules") or []),
        "cpp_dep_count": int((result.get("cpp_analysis") or {}).get("cpp_dep_count", 0)),
        "vendored_copyleft_files_count": int(
            (result.get("vendored_copyleft_headers") or {}).get("copyleft_file_count", 0)
        ),
        "agent_instructions_verdict": str(
            (result.get("agent_instruction_scan") or {}).get("verdict")
            or "SAFE_AGENT_INSTRUCTIONS"
        ),
        "agent_instructions_findings_count": len(
            (result.get("agent_instruction_scan") or {}).get("findings") or []
        ),
        "ai_models_detected_count": len(result.get("ai_models_detected") or []),
        "cyclonedx_spec_version": str(cdx_doc.get("specVersion") or ""),
        "cyclonedx_vex_vulnerabilities_count": len(vex_vulns),
        "spdx_spec_version": str(
            spdx_doc.get("specVersion")
            or spdx_doc.get("spdxVersion")
            or next(
                (
                    node.get("specVersion")
                    for node in (spdx_doc.get("@graph") or [])
                    if isinstance(node, dict)
                    and node.get("type") == "CreationInfo"
                    and node.get("specVersion")
                ),
                "unknown",
            )
        ),
        "elapsed_seconds": audit_elapsed,
    }

    # 4. Optional separate OPP-11 vault receipt + unsigned attestation scaffold.
    vault_section: dict[str, Any] = {
        "status": "skipped",
        "reason": "no --vault-db provided",
    }
    if vault_db is not None:
        vault_section = _ingest_vault_evidence(
            out_path,
            artifacts,
            vault_db,
            tenant,
            retention_days,
            target_path,
            policy,
            audit_summary,
        )
        artifacts["vault_receipt"] = out_path / ARTIFACT_FILENAMES["vault_receipt"]
        vault_section["receipt"] = _artifact_record(artifacts["vault_receipt"])

    # 5. Validate the reference agent folder manifest, structure, and instruction safety.
    folder_validation = blueprint.validate_agent_folder(folder_path)
    folder_summary = {
        "valid": bool(folder_validation.get("valid")),
        "target": str(folder_validation.get("target") or folder_path),
        "blueprint_version": folder_validation.get("blueprint_version"),
        "files_checked": list(folder_validation.get("files_checked") or []),
        "manifest_verified_files": int(folder_validation.get("manifest_verified_files") or 0),
        "errors": list(folder_validation.get("errors") or []),
        "warnings": list(folder_validation.get("warnings") or []),
        "agent_instruction_verdict": str(
            folder_validation.get("agent_instruction_verdict") or "NOT_SCANNED"
        ),
        "agent_instruction_findings_count": int(
            folder_validation.get("agent_instruction_findings_count") or 0
        ),
    }

    legal_status = audit_summary["legal_status"]
    is_blocked = legal_status.startswith("BLOCKED_")
    is_caution = legal_status.startswith("CAUTION_")
    policy_blocked_gate = bool(
        fail_on_blocked
        and (
            is_blocked
            or (policy == "eu-cra-2027" and (osv_vuln_count or 0) > 0)
            or (policy == "strict-ma-diligence" and (is_caution or unresolved_count > 0))
        )
    )
    policy_caution_gate = bool(fail_on_caution and is_caution)

    if not folder_summary["valid"]:
        exit_code = 4
        status = "invalid_agent_folder"
    elif policy_blocked_gate:
        exit_code = 2
        status = "ok"
    elif policy_caution_gate:
        exit_code = 3
        status = "ok"
    else:
        exit_code = 0
        status = "ok"

    next_action = _next_action(
        legal_status,
        osv_vuln_count,
        osv_kev_count,
        unresolved_count,
        target_summary["verdict"],
    )
    if not folder_summary["valid"]:
        next_action = "STOP_AND_FIX_AGENT_FOLDER_MANIFEST"

    artifact_records = {
        key: _artifact_record(path)
        for key, path in artifacts.items()
        if path.is_file()
    }
    elapsed = round(time.perf_counter() - t0, 3)
    summary = {
        "status": status,
        "exit_code": exit_code,
        "loop": "reference_shipsafe_agent",
        "target": str(target_path),
        "out_dir": str(out_path),
        "folder": str(folder_path),
        "policy_preset": policy,
        "offline": bool(offline),
        "started_at": started_at,
        "elapsed_seconds": elapsed,
        "instruction_scan": {
            "target": target_summary,
            "agent_folder": folder_scan_summary,
            "written": str(instruction_scan_path),
        },
        "audit": audit_summary,
        "replacements": {
            "written": str(artifacts["replacements"]),
            "entries_count": replacements_payload["entries_count"],
            "swaps_count": replacements_payload["swaps_count"],
            "packages": [
                f"{e['ecosystem']}:{e['package']}" for e in replacements_payload["entries"]
            ],
        },
        "artifacts": artifact_records,
        "vault": vault_section,
        "folder_validation": folder_summary,
        "policy_gate": {
            "fail_on_blocked": bool(fail_on_blocked),
            "fail_on_caution": bool(fail_on_caution),
            "blocked_triggered": policy_blocked_gate,
            "caution_triggered": policy_caution_gate,
        },
        "next_action": next_action,
        "human_escalation_required": bool(
            is_blocked
            or is_caution
            or target_summary["verdict"] != "SAFE_AGENT_INSTRUCTIONS"
            or (osv_kev_count or 0) > 0
            or (osv_vuln_count or 0) > 0
            or unresolved_count > 0
            or not folder_summary["valid"]
            or folder_summary["agent_instruction_verdict"]
            != "SAFE_AGENT_INSTRUCTIONS"
        ),
        "disclaimer": SHORT_DISCLAIMER,
    }
    summary_path = out_path / ARTIFACT_FILENAMES["run_summary"]
    _write_json(summary_path, summary)
    return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "ShipSafe Reference Folder-as-an-Agent one-command orchestrator "
            "(instruction scan -> audit/OSV/KEV/replacements/SBOM/exec summary/notices "
            "-> optional vault receipt -> folder manifest validation)."
        )
    )
    parser.add_argument(
        "target_positional",
        nargs="?",
        type=pathlib.Path,
        default=None,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--target",
        type=pathlib.Path,
        default=None,
        help="Local repository directory or single lockfile/manifest to audit",
    )
    parser.add_argument(
        "--out-dir",
        "--out",
        dest="out_dir",
        type=pathlib.Path,
        default=DEFAULT_OUT_DIR,
        help="Directory for generated evidence artifacts",
    )
    parser.add_argument(
        "--policy",
        type=str,
        choices=POLICY_CHOICES,
        default="eu-cra-2027",
        help="Compliance policy preset (default: eu-cra-2027)",
    )
    parser.add_argument(
        "--offline",
        "--no-registries",
        dest="offline",
        action="store_true",
        help="Skip all registry, OSV.dev, and CISA KEV network requests",
    )
    parser.add_argument(
        "--folder",
        type=pathlib.Path,
        default=None,
        help="Agent folder to validate (default: examples/reference_shipsafe_agent)",
    )
    parser.add_argument(
        "--vault-db",
        type=pathlib.Path,
        default=None,
        help="Optional SQLite evidence vault path; enables OPP-11 receipt + unsigned attestation",
    )
    parser.add_argument("--tenant", type=str, default="default", help="Vault tenant identifier")
    parser.add_argument(
        "--retention-days",
        type=int,
        default=3650,
        help="Vault retention days for ingested evidence (default: 3650)",
    )
    parser.add_argument("--brand-name", type=str, default="", help="Optional executive summary brand")
    parser.add_argument(
        "--check-slopsquatting",
        action="store_true",
        help="Also run pre-install slopsquatting checks on declared dependencies",
    )
    parser.add_argument(
        "--fail-on-blocked",
        action="store_true",
        help="Exit 2 on BLOCKED_* (and policy CVE/caution triggers matching verify_candidates.py)",
    )
    parser.add_argument(
        "--fail-on-caution",
        action="store_true",
        help="Exit 3 when legal_status is CAUTION_*",
    )
    parser.add_argument(
        "--max-registry-checks",
        type=int,
        default=150,
        help="Max live registry lookups during audit (default: 150)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    target = args.target if args.target is not None else args.target_positional
    if target is None:
        parser.error("--target is required")
    try:
        payload = run_agent_loop(
            target,
            args.out_dir,
            policy=args.policy,
            offline=args.offline,
            folder=args.folder,
            vault_db=args.vault_db,
            tenant=args.tenant,
            retention_days=args.retention_days,
            brand_name=args.brand_name,
            check_slopsquatting=args.check_slopsquatting,
            fail_on_blocked=args.fail_on_blocked,
            fail_on_caution=args.fail_on_caution,
            max_registry_checks=args.max_registry_checks,
        )
        print(json.dumps(payload, indent=2, sort_keys=True))
        return int(payload.get("exit_code", 0))
    except (ValueError, FileNotFoundError, RuntimeError, OSError, json.JSONDecodeError) as exc:
        print(
            json.dumps(
                {
                    "status": "error",
                    "code": "cli_error",
                    "message": str(exc),
                    "disclaimer": SHORT_DISCLAIMER,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
