"""
Pure-Python stdlib ShipSafe OSS Model Context Protocol (MCP) Server (OPP-06).

Implements stateless JSON-RPC 2.0 over stdio conforming to the MCP 2026-07-28
specification (JSON Schema 2020-12 tool definitions; standard -32602 invalid
params error code; zero external pip dependencies; prompt-injection-safe
structured JSON responses).

Exposed tools:
  1. check_package(ecosystem, name, version?, offline?)
  2. find_safe_replacement(ecosystem, blocked_package)
  3. audit_lockfile(path, policy?, offline?, check_slopsquatting?)
  4. search_safe_catalog(query, limit?, exclude_traps?)
"""

from __future__ import annotations

import json
import pathlib
import sys
from typing import Any

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

try:
    import build_local_fts_index as fts
except ImportError:
    fts = None  # Open-core bundle without local FTS5 builder
import sbom_and_notices as sn
import slopsquatting_firewall as sf
import verify_candidates as vc

SERVER_NAME = "shipsafe-oss-mcp"
SERVER_VERSION = "1.0.1"
PROTOCOL_VERSION = "2026-07-28"

JSON_SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "check_package",
        "description": (
            "Pre-install compliance, license, OSV/CISA-KEV vulnerability, and slopsquatting check "
            "for a single package before running npm/pip/uv/cargo/go install."
        ),
        "inputSchema": {
            "$schema": JSON_SCHEMA_DIALECT,
            "type": "object",
            "properties": {
                "ecosystem": {
                    "type": "string",
                    "enum": ["npm", "pypi", "crates", "gomod"],
                    "description": "Package registry ecosystem.",
                },
                "name": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Exact package or module name.",
                },
                "version": {
                    "type": "string",
                    "description": "Optional concrete version for OSV.dev + CISA KEV lookup.",
                },
                "offline": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, skip all outbound registry/OSV/KEV requests.",
                },
            },
            "required": ["ecosystem", "name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "find_safe_replacement",
        "description": (
            "Look up verified permissive (MIT/Apache-2.0/BSD) alternatives and migration notes "
            "for a blocked copyleft or proprietary package."
        ),
        "inputSchema": {
            "$schema": JSON_SCHEMA_DIALECT,
            "type": "object",
            "properties": {
                "ecosystem": {
                    "type": "string",
                    "enum": ["npm", "pypi", "crates", "gomod"],
                    "description": "Target ecosystem.",
                },
                "blocked_package": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Name of the blocked/restricted package to replace.",
                },
            },
            "required": ["ecosystem", "blocked_package"],
            "additionalProperties": False,
        },
    },
    {
        "name": "audit_lockfile",
        "description": (
            "Run a zero-code-upload local compliance, SBOM, OSV/CISA-KEV, and policy audit "
            "on a local repository directory or lockfile path."
        ),
        "inputSchema": {
            "$schema": JSON_SCHEMA_DIALECT,
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Absolute local path to a repo directory or lockfile.",
                },
                "policy": {
                    "type": "string",
                    "enum": ["default", "eu-cra-2027", "strict-ma-diligence", "agency-handoff"],
                    "default": "default",
                },
                "offline": {"type": "boolean", "default": False},
                "check_slopsquatting": {"type": "boolean", "default": False},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "search_safe_catalog",
        "description": (
            "Search ShipSafe's local SQLite FTS5 catalog (13,993 scored permissive repos) in <20ms "
            "for clean commercial-safe libraries."
        ),
        "inputSchema": {
            "$schema": JSON_SCHEMA_DIALECT,
            "type": "object",
            "properties": {
                "query": {"type": "string", "minLength": 1},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 5},
                "exclude_traps": {"type": "boolean", "default": True},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
]


def _tool_check_package(args: dict[str, Any]) -> dict[str, Any]:
    eco = str(args.get("ecosystem") or "").lower().strip()
    name = str(args.get("name") or "").strip()
    version = str(args.get("version") or "").strip()
    offline = bool(args.get("offline", False))

    if eco not in ("npm", "pypi", "crates", "gomod") or not name:
        raise ValueError("Valid 'ecosystem' (npm|pypi|crates|gomod) and non-empty 'name' are required.")

    reps = vc.lookup_safe_replacements(eco, name)
    repo_matches = (
        fts.resolve_package_to_repo(eco, name)
        if (fts is not None and fts.DEFAULT_OUTPUT_DB.exists())
        else []
    )

    lic = None
    if not offline and eco in ("npm", "pypi", "crates"):
        lic = vc.fetch_registry_license(eco, name)
    elif repo_matches:
        lic = repo_matches[0].get("license")

    lic_status = vc.classify_license_expression(lic or "UNKNOWN")
    if name.lower() in vc.KNOWN_RESTRICTED_PACKAGES:
        lic_status = "BLOCKED"
        lic = lic or vc.KNOWN_RESTRICTED_PACKAGES[name.lower()]

    slop = (
        sf.check_package_slopsquatting(eco, name, check_registries=not offline)
        if eco in ("npm", "pypi", "crates")
        else {"verdict": "SAFE", "reasons": [], "typosquat_candidates": []}
    )

    osv_res: dict[str, Any] = {
        "osv_status": "skipped (no version provided)" if not version else "skipped (offline)",
        "osv_vuln_count": None,
        "osv_kev_count": None,
        "osv_vulnerabilities": [],
    }
    if version and not offline:
        osv_res = sn.query_osv_vulnerabilities(
            [{"ecosystem": eco, "package": name, "version": version}],
            check_registries=True,
        )

    if lic_status == "BLOCKED" or slop["verdict"].startswith("BLOCKED_"):
        verdict = "BLOCKED"
        agent_action = "DO_NOT_INSTALL_REQUIRE_HUMAN_APPROVAL"
    elif (osv_res.get("osv_kev_count") or 0) > 0:
        verdict = "BLOCKED_CISA_KEV"
        agent_action = "DO_NOT_INSTALL_ACTIVELY_EXPLOITED_KEV"
    elif lic_status in ("CAUTION", "UNKNOWN") or slop["verdict"].startswith("CAUTION_") or (osv_res.get("osv_vuln_count") or 0) > 0:
        verdict = "CAUTION_REVIEW_REQUIRED"
        agent_action = "PAUSE_FOR_HUMAN_REVIEW"
    else:
        verdict = "SAFE"
        agent_action = "ALLOW_UNDER_STANDARD_ATTRIBUTION"

    return {
        "ecosystem": eco,
        "package": name,
        "version": version or None,
        "verdict": verdict,
        "agent_action": agent_action,
        "detected_license": lic or "UNKNOWN",
        "license_classification": lic_status,
        "slopsquatting": slop,
        "osv_status": osv_res.get("osv_status"),
        "osv_vuln_count": osv_res.get("osv_vuln_count"),
        "osv_kev_count": osv_res.get("osv_kev_count"),
        "osv_vulnerabilities": (osv_res.get("osv_vulnerabilities") or [])[:5],
        "mapped_github_repos": repo_matches[:3],
        "safe_replacements": reps,
        "disclaimer": sn.SHORT_DISCLAIMER,
    }


def _tool_find_safe_replacement(args: dict[str, Any]) -> dict[str, Any]:
    eco = str(args.get("ecosystem") or "").lower().strip()
    pkg = str(args.get("blocked_package") or "").strip()
    if eco not in ("npm", "pypi", "crates", "gomod") or not pkg:
        raise ValueError("Valid 'ecosystem' and non-empty 'blocked_package' are required.")

    curated = vc.lookup_safe_replacements(eco, pkg)
    fts_fallback: list[dict[str, Any]] = []
    if not curated and fts is not None and fts.DEFAULT_OUTPUT_DB.exists():
        qres = fts.query_fts_index(pkg.replace("-", " "), limit=5, exclude_traps=True)
        fts_fallback = [
            {
                "full_name": r["full_name"],
                "license": r["license"],
                "stars": r["stars"],
                "package": r["npm_package"] or r["pypi_package"] or r["go_module"] or None,
                "verification_tier": "Discovered (requires verification)",
            }
            for r in qres["results"]
        ]

    return {
        "ecosystem": eco,
        "blocked_package": pkg,
        "curated_replacements": curated,
        "fts_candidates_unverified": fts_fallback,
        "agent_instruction": (
            "Only install candidates verified for your intended use case; "
            "escalate unverified FTS candidates for human review."
        ),
        "disclaimer": sn.SHORT_DISCLAIMER,
    }


def _tool_audit_lockfile(args: dict[str, Any]) -> dict[str, Any]:
    raw_path = str(args.get("path") or "").strip()
    policy = str(args.get("policy") or "default").strip()
    offline = bool(args.get("offline", False))
    check_slop = bool(args.get("check_slopsquatting", False))

    if not raw_path:
        raise ValueError("'path' is required.")
    if policy not in ("default", "eu-cra-2027", "strict-ma-diligence", "agency-handoff"):
        raise ValueError(f"Invalid policy preset: {policy}")

    target = pathlib.Path(raw_path)
    if not target.exists():
        raise ValueError(f"Target path not found: {raw_path}")

    res = vc.audit_local_target(
        target,
        check_registries=not offline,
        policy=policy,
        check_slopsquatting=check_slop,
    )
    return {
        "target": str(target.resolve()),
        "legal_status": res["legal_status"],
        "policy_preset": res.get("policy_preset", policy),
        "runtime_dep_count": res["runtime_dep_count"],
        "transitive_dep_count": res["transitive_dep_count"],
        "lockfiles_parsed": res["lockfiles_parsed"],
        "blocked_count": len(res["blocked_dependencies"]),
        "caution_count": len(res["caution_dependencies"]),
        "unresolved_count": len(res.get("unresolved_dependencies") or []),
        "osv_status": res.get("osv_status"),
        "osv_vuln_count": res.get("osv_vuln_count"),
        "osv_kev_count": res.get("osv_kev_count"),
        "blocked_findings": sn._group_dependency_findings(res["blocked_dependencies"])[:10],
        "caution_findings": sn._group_dependency_findings(res["caution_dependencies"])[:10],
        "slopsquatting_alerts": (res.get("slopsquatting_alerts") or [])[:10],
        "disclaimer": sn.SHORT_DISCLAIMER,
    }


def _tool_search_safe_catalog(args: dict[str, Any]) -> dict[str, Any]:
    query = str(args.get("query") or "").strip()
    if not query:
        raise ValueError("'query' must be non-empty.")
    limit = int(args.get("limit", 5))
    limit = max(1, min(20, limit))
    exclude_traps = bool(args.get("exclude_traps", True))
    if fts is None or not fts.DEFAULT_OUTPUT_DB.exists():
        return {
            "query": query,
            "status": "fts_index_not_built",
            "results": [],
            "disclaimer": sn.SHORT_DISCLAIMER,
        }
    payload = fts.query_fts_index(query, limit=limit, exclude_traps=exclude_traps)
    if isinstance(payload, dict):
        payload.setdefault("disclaimer", sn.SHORT_DISCLAIMER)
    return payload


_TOOL_DISPATCH = {
    "check_package": _tool_check_package,
    "find_safe_replacement": _tool_find_safe_replacement,
    "audit_lockfile": _tool_audit_lockfile,
    "search_safe_catalog": _tool_search_safe_catalog,
}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_jsonrpc_message(msg: Any) -> dict[str, Any] | None:
    """Process a single parsed JSON-RPC 2.0 message and return a response dict (or None for notifications)."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        req_id = msg.get("id") if isinstance(msg, dict) else None
        return _jsonrpc_error(req_id, -32600, "Invalid JSON-RPC 2.0 request")

    method = msg["method"]
    req_id = msg.get("id")
    params = msg.get("params") or {}

    # Notifications (no id) require no response
    if req_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}

    if method == "tools/call":
        if not isinstance(params, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params: object expected")
        tool_name = params.get("name")
        tool_args = params.get("arguments") or {}
        if tool_name not in _TOOL_DISPATCH:
            return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")
        if not isinstance(tool_args, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid tool arguments: object expected")
        try:
            payload = _TOOL_DISPATCH[tool_name](tool_args)
            if isinstance(payload, dict):
                payload.setdefault("disclaimer", sn.SHORT_DISCLAIMER)
        except ValueError as exc:
            return _jsonrpc_error(req_id, -32602, str(exc))
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                    "isError": True,
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                "isError": False,
            },
        }

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def serve_stdio() -> None:
    """Run stateless line-delimited JSON-RPC 2.0 loop over stdin/stdout."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        resp = handle_jsonrpc_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


USAGE = """usage: shipsafe-mcp [--help] [--version] [--stdio]

ShipSafe OSS MCP server (stdio transport, pure Python stdlib).

With no arguments, reads newline-delimited MCP JSON-RPC 2.0 messages from
stdin and writes responses to stdout. Run with --help or --version for CLI
usage; run `shipsafe --local <path>` (or `python -m verify_candidates
--local <path>`) for local lockfile/SBOM audits outside MCP.
"""


def main() -> None:
    """Console-script entry point for `shipsafe-mcp`."""
    args = sys.argv[1:]
    if any(arg in ("-h", "--help") for arg in args):
        print(USAGE.rstrip())
        return
    if any(arg in ("-V", "--version") for arg in args):
        print(f"ShipSafe OSS MCP {SERVER_VERSION}")
        return
    remaining = [arg for arg in args if arg != "--stdio"]
    if remaining:
        sys.stderr.write(f"shipsafe-mcp: unrecognized arguments: {' '.join(remaining)}\n{USAGE}")
        raise SystemExit(2)
    if not args and sys.stdin.isatty():
        print(USAGE.rstrip())
        return
    serve_stdio()


if __name__ == "__main__":
    main()
