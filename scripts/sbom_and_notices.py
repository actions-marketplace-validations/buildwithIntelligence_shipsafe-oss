"""
Procurement-Grade SBOM (CycloneDX 1.5 & SPDX 2.3), Verbatim Attribution
(`THIRD_PARTY_NOTICES.txt`), and GitHub PR Gate Summary Generator.

100% Python 3.11+ standard library — zero external pip dependencies, zero code upload.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import html
import json
import os
import pathlib
import re
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

from disclaimer import LEGAL_EVIDENCE_DISCLAIMER, SHORT_DISCLAIMER

TOOL_VENDOR = "ShipSafe OSS"
TOOL_NAME = "shipsafe-compliance-gate"
TOOL_VERSION = "4.0.0"

_SPDX_ID_CLEAN_RE = re.compile(r"[^A-Za-z0-9.-]+")

# Canonical SPDX License Identifiers commonly encountered across npm, PyPI, crates.io, and Go
KNOWN_VALID_SPDX_IDS: dict[str, str] = {
    s.upper(): s
    for s in (
        "MIT",
        "Apache-2.0",
        "Apache-1.1",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "BSD-4-Clause",
        "0BSD",
        "ISC",
        "Unlicense",
        "CC0-1.0",
        "CC-BY-3.0",
        "CC-BY-4.0",
        "CC-BY-NC-4.0",
        "CC-BY-SA-4.0",
        "MPL-2.0",
        "Zlib",
        "PSF-2.0",
        "Python-2.0",
        "BlueOak-1.0.0",
        "WTFPL",
        "Artistic-2.0",
        "EPL-1.0",
        "EPL-2.0",
        "UPL-1.0",
        "PostgreSQL",
        "BSL-1.0",
        "BUSL-1.1",
        "SSPL-1.0",
        "AGPL-3.0",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "GPL-2.0",
        "GPL-2.0+",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0",
        "GPL-3.0+",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "LGPL-2.0",
        "LGPL-2.1",
        "LGPL-2.1+",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0",
        "LGPL-3.0+",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
    )
}

_LICENSE_ALIASES: dict[str, str] = {
    "MIT LICENSE": "MIT",
    "APACHE SOFTWARE LICENSE": "Apache-2.0",
    "APACHE 2.0": "Apache-2.0",
    "APACHE LICENSE 2.0": "Apache-2.0",
    "APACHE LICENSE, VERSION 2.0": "Apache-2.0",
    "BSD LICENSE": "BSD-3-Clause",
    "BSD": "BSD-3-Clause",
    "ISC LICENSE": "ISC",
    "ISC LICENSE (ISCL)": "ISC",
    "PYTHON SOFTWARE FOUNDATION LICENSE": "PSF-2.0",
    "THE UNLICENSE (UNLICENSE)": "Unlicense",
    "MOZILLA PUBLIC LICENSE 2.0 (MPL 2.0)": "MPL-2.0",
    "CC0 1.0 UNIVERSAL (CC0 1.0) PUBLIC DOMAIN DEDICATION": "CC0-1.0",
    "GNU AFFERO GENERAL PUBLIC LICENSE V3": "AGPL-3.0-only",
    "GNU AFFERO GENERAL PUBLIC LICENSE V3 OR LATER (AGPLV3+)": "AGPL-3.0-or-later",
    "AGPL": "AGPL-3.0-or-later",
    "GNU GENERAL PUBLIC LICENSE V3 (GPLV3)": "GPL-3.0-only",
    "GNU GENERAL PUBLIC LICENSE V2 (GPLV2)": "GPL-2.0-only",
    "GPL": "GPL-3.0-or-later",
    "GNU LESSER GENERAL PUBLIC LICENSE V3 (LGPLV3)": "LGPL-3.0-only",
    "GNU LESSER GENERAL PUBLIC LICENSE V2 (LGPLV2)": "LGPL-2.1-only",
    "LGPL": "LGPL-3.0-or-later",
}


def normalize_spdx_license(raw_lic: str) -> tuple[str | None, bool]:
    """
    Attempt to normalize a raw license string into a schema-valid SPDX ID or
    SPDX boolean expression.
    Returns (normalized_spdx_or_None, is_compound_expression).
    """
    cleaned = raw_lic.strip()
    if not cleaned or cleaned.upper() in ("NOASSERTION", "NONE", "UNRECOGNIZED_TEXT", "UNKNOWN"):
        return None, False

    # Strip surrounding parentheses if balanced single group
    if cleaned.startswith("(") and cleaned.endswith(")") and "(" not in cleaned[1:-1]:
        cleaned = cleaned[1:-1].strip()

    upper = cleaned.upper()
    if upper in KNOWN_VALID_SPDX_IDS:
        return KNOWN_VALID_SPDX_IDS[upper], False
    if upper in _LICENSE_ALIASES:
        return _LICENSE_ALIASES[upper], False

    # Normalize Cargo/PyPI "/" separator or boolean OR/AND expressions
    if "/" in cleaned or re.search(r"\b(?:OR|AND)\b", cleaned, re.I):
        # First check if all "/" or "OR" separated parts map cleanly to valid SPDX IDs
        if " AND " not in upper:
            parts = [p.strip(" ()") for p in re.split(r"\s*/\s*|\s+OR\s+", cleaned, flags=re.I) if p.strip(" ()")]
            mapped_or: list[str] = []
            for p in parts:
                pu = p.upper()
                spdx = KNOWN_VALID_SPDX_IDS.get(pu) or _LICENSE_ALIASES.get(pu)
                if not spdx:
                    mapped_or = []
                    break
                if spdx not in mapped_or:
                    mapped_or.append(spdx)
            if len(mapped_or) == 1:
                return mapped_or[0], False
            if len(mapped_or) >= 2:
                return " OR ".join(mapped_or), True
        else:
            parts = [p.strip(" ()") for p in re.split(r"\s+AND\s+", cleaned, flags=re.I) if p.strip(" ()")]
            mapped_and: list[str] = []
            for p in parts:
                pu = p.upper()
                spdx = KNOWN_VALID_SPDX_IDS.get(pu) or _LICENSE_ALIASES.get(pu)
                if not spdx:
                    mapped_and = []
                    break
                if spdx not in mapped_and:
                    mapped_and.append(spdx)
            if len(mapped_and) == 1:
                return mapped_and[0], False
            if len(mapped_and) >= 2:
                return " AND ".join(mapped_and), True

    return None, False


def _utc_iso_z() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_purl(ecosystem: str, package: str, version: str = "") -> str:
    """Construct a standard Package URL (purl) for CycloneDX and SPDX externalRefs."""
    eco = ecosystem.lower().strip()
    pkg = package.strip()
    ver_suffix = f"@{urllib.parse.quote(version.strip(), safe='')}" if version.strip() else ""

    if eco == "npm":
        if pkg.startswith("@") and "/" in pkg:
            scope, name = pkg.split("/", 1)
            encoded_scope = urllib.parse.quote(scope, safe="")
            encoded_name = urllib.parse.quote(name, safe="")
            return f"pkg:npm/{encoded_scope}/{encoded_name}{ver_suffix}"
        return f"pkg:npm/{urllib.parse.quote(pkg, safe='')}{ver_suffix}"

    if eco == "pypi":
        norm = pkg.lower().replace("_", "-")
        return f"pkg:pypi/{urllib.parse.quote(norm, safe='')}{ver_suffix}"

    if eco == "crates":
        return f"pkg:cargo/{urllib.parse.quote(pkg, safe='')}{ver_suffix}"

    if eco == "gomod":
        clean_mod = "/".join(urllib.parse.quote(seg, safe="") for seg in pkg.split("/"))
        return f"pkg:golang/{clean_mod}{ver_suffix}"

    return f"pkg:generic/{urllib.parse.quote(pkg, safe='')}{ver_suffix}"


def _collect_component_inventory(result: dict[str, Any]) -> list[dict[str, str]]:
    """
    Merge inventory entries produced by verify_directory() into a deterministic
    sorted component list: [{ecosystem, name, version, license, purl}].
    """
    raw_components = result.get("dependency_inventory") or []
    seen: set[tuple[str, str]] = set()
    inventory: list[dict[str, str]] = []

    for item in raw_components:
        eco = str(item.get("ecosystem") or "generic").strip()
        name = str(item.get("package") or "").strip()
        if not name:
            continue
        key = (eco, name.lower())
        if key in seen:
            continue
        seen.add(key)
        version = str(item.get("version") or "").strip()
        lic = str(item.get("license") or "").strip()
        inventory.append(
            {
                "ecosystem": eco,
                "name": name,
                "version": version,
                "license": lic,
                "purl": build_purl(eco, name, version),
            }
        )

    # OPP-13: merge offline static component-intel inventory (containers, Terraform providers, native deps)
    for item in result.get("component_intel_inventory") or []:
        eco = str(item.get("ecosystem") or "generic").strip()
        name = str(item.get("package") or "").strip()
        if not name:
            continue
        key = (eco, name.lower())
        if key in seen:
            continue
        seen.add(key)
        version = str(item.get("version") or "").strip()
        lic = str(item.get("license") or "").strip()
        inventory.append(
            {
                "ecosystem": eco,
                "name": name,
                "version": version,
                "license": lic,
                "purl": build_purl(eco, name, version),
            }
        )

    inventory.sort(key=lambda c: (c["ecosystem"], c["name"].lower()))
    return inventory


def _cyclonedx_license_choice(raw_lic: str) -> list[dict[str, Any]]:
    cleaned = raw_lic.strip()
    if not cleaned or cleaned.upper() in ("NOASSERTION", "UNRECOGNIZED_TEXT"):
        return []
    spdx_norm, is_expr = normalize_spdx_license(cleaned)
    if spdx_norm:
        if is_expr:
            return [{"expression": spdx_norm}]
        return [{"license": {"id": spdx_norm}}]
    return [{"license": {"name": cleaned[:160]}}]


AI_MODEL_LICENSE_RULES: dict[str, dict[str, str]] = {
    "llama": {
        "family": "Meta Llama",
        "license": "Llama-3-Community-License",
        "commercial_rule": "Commercial use permitted below 700M monthly active users; attribution ('Built with Llama') required.",
        "risk": "CAUTION_COMMERCIAL_THRESHOLD",
    },
    "gemma": {
        "family": "Google Gemma",
        "license": "Gemma-Terms-of-Use",
        "commercial_rule": "Commercial use permitted subject to Gemma Prohibited Use Policy and redistribution notice.",
        "risk": "CAUTION_USE_RESTRICTIONS",
    },
    "qwen": {
        "family": "Alibaba Qwen",
        "license": "Apache-2.0 (most weights; verify 72B/legacy Qwen License)",
        "commercial_rule": "Permissive Apache-2.0 for Qwen2.5/Qwen3 open weights; verify specific model card.",
        "risk": "PASS_VERIFY_MODEL_CARD",
    },
    "mistral": {
        "family": "Mistral AI",
        "license": "Apache-2.0 (base/open) / MRL (non-production research models)",
        "commercial_rule": "Verify weight tag: Apache-2.0 models are commercial-safe; Mistral Research License (MRL) is non-commercial.",
        "risk": "CAUTION_VERIFY_WEIGHT_LICENSE",
    },
    "deepseek": {
        "family": "DeepSeek",
        "license": "MIT (V3/R1) / DeepSeek-Model-License (older weights)",
        "commercial_rule": "MIT for DeepSeek-V3/R1 weights; older weights carry use-based restrictions.",
        "risk": "PASS_VERIFY_MODEL_CARD",
    },
}

_AI_MODEL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("llama", re.compile(r"\b(?:meta-)?llama[-_ ]?(?:3(?:\.\d)?|2|4)\b", re.IGNORECASE)),
    ("gemma", re.compile(r"\bgemma[-_ ]?(?:2|3|\d+b)\b", re.IGNORECASE)),
    ("qwen", re.compile(r"\bqwen[-_ ]?(?:2(?:\.5)?|3|\d+b)\b", re.IGNORECASE)),
    ("mistral", re.compile(r"\b(?:mistral|mixtral)[-_ ]?(?:7b|8x\d+b|large|small|nemo)\b", re.IGNORECASE)),
    ("deepseek", re.compile(r"\bdeepseek[-_ ]?(?:r1|v3|v2|coder)\b", re.IGNORECASE)),
]


def detect_ai_models_in_directory(repo_dir: pathlib.Path) -> list[dict[str, str]]:
    """Lightweight stdlib scan of root manifests/configs for open-weight AI model references."""
    target_files = (
        "README.md",
        "Modelfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        ".env.example",
        "package.json",
        "pyproject.toml",
        "requirements.txt",
    )
    found: dict[str, dict[str, str]] = {}
    for fname in target_files:
        fp = repo_dir / fname
        if not fp.is_file():
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")[:32000]
        except Exception:
            continue
        for key, rx in _AI_MODEL_PATTERNS:
            if key in found:
                continue
            m = rx.search(text)
            if m:
                rule = AI_MODEL_LICENSE_RULES[key]
                found[key] = {
                    "model_key": key,
                    "matched_token": m.group(0),
                    "source_file": fname,
                    "family": rule["family"],
                    "license": rule["license"],
                    "commercial_rule": rule["commercial_rule"],
                    "risk": rule["risk"],
                }
    return list(found.values())


def generate_cyclonedx_sbom(
    result: dict[str, Any],
    spec_version: str = "1.5",
) -> dict[str, Any]:
    """Generate a schema-valid CycloneDX 1.5 or 1.7 JSON SBOM (with VEX, TLP, citations & ML-BOM modelCards)."""
    ver = "1.7" if str(spec_version).strip() == "1.7" else "1.5"
    target_name = str(result.get("full_name") or "local-application").strip() or "local-application"
    root_lic = str(result.get("verified_file_license") or "").strip()
    timestamp = _utc_iso_z()
    components_in = _collect_component_inventory(result)

    cdx_components: list[dict[str, Any]] = []
    dep_refs: list[str] = []

    for comp in components_in:
        purl = comp["purl"]
        dep_refs.append(purl)
        entry: dict[str, Any] = {
            "type": "library",
            "bom-ref": purl,
            "name": comp["name"],
            "purl": purl,
        }
        if comp["version"]:
            entry["version"] = comp["version"]
        lic_choice = _cyclonedx_license_choice(comp["license"])
        if lic_choice:
            entry["licenses"] = lic_choice
        cdx_components.append(entry)

    # Add AI/ML-BOM modelCard components when AI models were detected
    ai_models = result.get("ai_models_detected") or []
    for mdl in ai_models:
        m_ref = f"ml-model:{mdl.get('model_key', 'unknown')}"
        dep_refs.append(m_ref)
        cdx_components.append(
            {
                "type": "machine-learning-model",
                "bom-ref": m_ref,
                "name": str(mdl.get("matched_token") or mdl.get("family") or "open-weight-model"),
                "licenses": [{"license": {"name": str(mdl.get("license") or "Custom-Model-License")}}],
                "modelCard": {
                    "modelParameters": {
                        "approach": {"type": "generative"},
                    },
                    "considerations": {
                        "ethicalConsiderations": [
                            {"name": "Commercial License Threshold", "mitigationStrategy": str(mdl.get("commercial_rule") or "")}
                        ]
                    },
                },
            }
        )

    root_ref = f"app:{_SPDX_ID_CLEAN_RE.sub('-', target_name).strip('-') or 'root'}"
    root_component: dict[str, Any] = {
        "type": "application",
        "bom-ref": root_ref,
        "name": target_name,
    }
    root_choice = _cyclonedx_license_choice(root_lic)
    if root_choice:
        root_component["licenses"] = root_choice

    metadata_block: dict[str, Any] = {
        "timestamp": timestamp,
        "tools": [
            {
                "vendor": TOOL_VENDOR,
                "name": TOOL_NAME,
                "version": TOOL_VERSION,
            }
        ],
        "component": root_component,
    }
    if ver == "1.7":
        metadata_block["distributionConstraints"] = {"tlp": "CLEAR"}

    cdx_doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": ver,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": metadata_block,
        "components": cdx_components,
        "dependencies": [
            {
                "ref": root_ref,
                "dependsOn": dep_refs,
            }
        ],
    }
    if ver == "1.7":
        cdx_doc["$schema"] = "http://cyclonedx.org/schema/bom-1.7.schema.json"
        cdx_doc["citations"] = [
            {
                "pointers": ["/components"],
                "timestamp": timestamp,
                "attributedTo": TOOL_NAME,
                "process": "Deterministic local manifest/lockfile & registry metadata verification",
            }
        ]

    # Emit CycloneDX VEX vulnerabilities[] block when OSV.dev / CISA KEV findings exist
    osv_vulns = result.get("osv_vulnerabilities") or []
    if osv_vulns:
        cdx_vulns: list[dict[str, Any]] = []
        for v in osv_vulns:
            vid = str(v.get("id") or "").strip()
            if not vid:
                continue
            pkg_purl = build_purl(
                str(v.get("ecosystem") or "generic"),
                str(v.get("package") or ""),
                str(v.get("version") or ""),
            )
            kev_hit = bool(v.get("kev_match"))
            analysis_detail = (
                f"Listed in CISA KEV (dueDate={v.get('kev_due_date') or 'N/A'}, "
                f"ransomware={v.get('kev_ransomware') or 'Unknown'}, "
                f"forensicTriage={v.get('kev_forensic_triage')})."
                if kev_hit
                else "Matched via OSV.dev batch query; awaiting reachability triage."
            )
            v_entry: dict[str, Any] = {
                "id": vid,
                "source": {"name": "CISA KEV + OSV.dev" if kev_hit else "OSV.dev"},
                "description": str(v.get("summary") or "Vulnerability reported by OSV.dev"),
                "analysis": {
                    "state": "exploitable" if kev_hit else "in_triage",
                    "detail": analysis_detail,
                },
                "affects": [{"ref": pkg_purl}],
            }
            if v.get("severity"):
                v_entry["ratings"] = [{"severity": str(v["severity"])}]
            if v.get("aliases"):
                v_entry["advisories"] = [{"title": str(a)} for a in v["aliases"]]
            cdx_vulns.append(v_entry)
        if cdx_vulns:
            cdx_doc["vulnerabilities"] = cdx_vulns

    return cdx_doc


def _spdx_license_field(raw_lic: str) -> str:
    spdx_norm, _ = normalize_spdx_license(raw_lic)
    return spdx_norm if spdx_norm else "NOASSERTION"


def generate_spdx_sbom(result: dict[str, Any], spec_version: str = "2.3") -> dict[str, Any]:
    """Generate a schema-valid SPDX 2.3 JSON or SPDX 3.0.1 JSON-LD SBOM dictionary."""
    target_name = str(result.get("full_name") or "local-application").strip() or "local-application"
    safe_doc_slug = _SPDX_ID_CLEAN_RE.sub("-", target_name).strip("-") or "application"
    root_lic = _spdx_license_field(str(result.get("verified_file_license") or ""))
    created = _utc_iso_z()
    components_in = _collect_component_inventory(result)

    if str(spec_version).strip() == "3.0.1":
        ns = f"https://shipsafe.oss/spdx3/{uuid.uuid4()}"
        creation_id = f"{ns}/creation-info"
        doc_id = f"{ns}/document"
        root_id = f"{ns}/pkg-root"
        graph: list[dict[str, Any]] = [
            {
                "type": "CreationInfo",
                "@id": creation_id,
                "specVersion": "3.0.1",
                "created": created,
                "createdBy": [f"{ns}/tool-shipsafe"],
            },
            {
                "type": "Tool",
                "@id": f"{ns}/tool-shipsafe",
                "creationInfo": creation_id,
                "name": f"{TOOL_NAME}-{TOOL_VERSION}",
            },
            {
                "type": "software_Package",
                "@id": root_id,
                "creationInfo": creation_id,
                "name": target_name,
                "software_primaryPurpose": "application",
            },
        ]
        dep_ids: list[str] = []
        for idx, comp in enumerate(components_in, start=1):
            pkg_id = f"{ns}/pkg-{idx}"
            dep_ids.append(pkg_id)
            node: dict[str, Any] = {
                "type": "software_Package",
                "@id": pkg_id,
                "creationInfo": creation_id,
                "name": comp["name"],
                "software_packageUrl": comp["purl"],
            }
            if comp["version"]:
                node["software_packageVersion"] = comp["version"]
            graph.append(node)
            lic_expr = _spdx_license_field(comp["license"])
            if lic_expr != "NOASSERTION":
                lic_id = f"{ns}/lic-{idx}"
                graph.append(
                    {
                        "type": "simplelicensing_LicenseExpression",
                        "@id": lic_id,
                        "creationInfo": creation_id,
                        "simplelicensing_licenseExpression": lic_expr,
                    }
                )
                graph.append(
                    {
                        "type": "Relationship",
                        "@id": f"{ns}/rel-lic-{idx}",
                        "creationInfo": creation_id,
                        "relationshipType": "hasConcludedLicense",
                        "from": pkg_id,
                        "to": [lic_id],
                    }
                )
        if dep_ids:
            graph.append(
                {
                    "type": "Relationship",
                    "@id": f"{ns}/rel-deps",
                    "creationInfo": creation_id,
                    "relationshipType": "dependsOn",
                    "from": root_id,
                    "to": dep_ids,
                }
            )
        graph.append(
            {
                "type": "SpdxDocument",
                "@id": doc_id,
                "creationInfo": creation_id,
                "name": f"{safe_doc_slug}-sbom",
                "rootElement": [root_id],
            }
        )
        return {
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@graph": graph,
        }

    packages: list[dict[str, Any]] = [
        {
            "SPDXID": "SPDXRef-RootPackage",
            "name": target_name,
            "versionInfo": str(result.get("commit_sha") or "local"),
            "downloadLocation": str(result.get("html_url") or "NOASSERTION") or "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": root_lic,
            "licenseDeclared": root_lic,
            "copyrightText": "NOASSERTION",
        }
    ]
    relationships: list[dict[str, str]] = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-RootPackage",
        }
    ]

    for idx, comp in enumerate(components_in, start=1):
        clean_pkg = _SPDX_ID_CLEAN_RE.sub("-", comp["name"]).strip("-") or f"pkg{idx}"
        spdx_id = f"SPDXRef-Package-{idx}-{clean_pkg[:48]}"
        spdx_lic = _spdx_license_field(comp["license"])
        pkg_entry: dict[str, Any] = {
            "SPDXID": spdx_id,
            "name": comp["name"],
            "versionInfo": comp["version"] or "NOASSERTION",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": spdx_lic,
            "licenseDeclared": spdx_lic,
            "copyrightText": "NOASSERTION",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": comp["purl"],
                }
            ],
        }
        packages.append(pkg_entry)
        relationships.append(
            {
                "spdxElementId": "SPDXRef-RootPackage",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": spdx_id,
            }
        )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{target_name}-sbom",
        "documentNamespace": f"https://shipsafe.oss/spdx/{safe_doc_slug}/{uuid.uuid4()}",
        "creationInfo": {
            "created": created,
            "creators": [f"Tool: {TOOL_NAME}-{TOOL_VERSION}"],
        },
        "packages": packages,
        "relationships": relationships,
    }


def _scan_installed_node_notices(repo_dir: pathlib.Path) -> dict[str, dict[str, Any]]:
    """
    Extract verbatim LICENSE and NOTICE files from local node_modules/ (including pnpm .pnpm).
    Prunes package source/build subdirectories immediately at package roots for ~20-40x speedup.
    """
    nm_root = repo_dir / "node_modules"
    if not nm_root.is_dir():
        return {}

    extracted: dict[str, dict[str, Any]] = {}
    for root, dirs, files in os.walk(nm_root):
        dirs[:] = sorted(d for d in dirs if d == ".pnpm" or not d.startswith("."))
        if "package.json" not in files:
            continue
        pkg_dir = pathlib.Path(root)
        try:
            meta = json.loads((pkg_dir / "package.json").read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        if not isinstance(meta, dict):
            continue
        name = str(meta.get("name") or "").strip()
        if not name:
            continue

        # Valid package root reached: prune src/dist/lib/esm/types dirs; only descend into nested node_modules
        dirs[:] = ["node_modules"] if "node_modules" in dirs else []

        if name.lower() in extracted:
            continue
        version = str(meta.get("version") or "").strip()
        lic_val = meta.get("license")
        lic_str = (
            str(lic_val.get("type") or "")
            if isinstance(lic_val, dict)
            else str(lic_val or "")
        ).strip()

        texts: list[tuple[str, str]] = []
        for fname in sorted(files):
            upper = fname.upper()
            if upper.startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE")):
                fpath = pkg_dir / fname
                try:
                    if fpath.is_file() and fpath.stat().st_size <= 120_000:
                        body = fpath.read_text(encoding="utf-8", errors="ignore").strip()
                        if body:
                            texts.append((fname, body))
                except OSError:
                    continue
        if texts:
            extracted[name.lower()] = {
                "ecosystem": "npm",
                "name": name,
                "version": version,
                "license": lic_str,
                "files": texts,
            }
    return extracted


def _find_dist_info_dirs(vroot: pathlib.Path) -> list[pathlib.Path]:
    """Locate *.dist-info directories directly inside site-packages without walking package source trees."""
    candidates: list[pathlib.Path] = []
    win_sp = vroot / "Lib" / "site-packages"
    if win_sp.is_dir():
        candidates.extend(sorted(win_sp.glob("*.dist-info")))
    for posix_sp in sorted(vroot.glob("lib*/python*/site-packages")):
        if posix_sp.is_dir():
            candidates.extend(sorted(posix_sp.glob("*.dist-info")))
    if candidates:
        return candidates
    return sorted(vroot.rglob("*.dist-info"))


def _scan_installed_python_notices(repo_dir: pathlib.Path) -> dict[str, dict[str, Any]]:
    """Extract verbatim LICENSE and NOTICE files from local .venv / venv *.dist-info directories."""
    extracted: dict[str, dict[str, Any]] = {}
    venv_roots = [
        p
        for p in (repo_dir / ".venv", repo_dir / "venv", repo_dir / ".env_venv")
        if p.is_dir()
    ]
    for vroot in venv_roots:
        for dist_info in _find_dist_info_dirs(vroot):
            if not dist_info.is_dir():
                continue
            meta_file = dist_info / "METADATA"
            name = ""
            version = ""
            lic_expr = ""
            lic_legacy = ""
            if meta_file.is_file():
                try:
                    for line in meta_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                        if not line.strip():
                            break
                        if line.startswith("Name:") and not name:
                            name = line.split(":", 1)[1].strip()
                        elif line.startswith("Version:") and not version:
                            version = line.split(":", 1)[1].strip()
                        elif line.startswith("License-Expression:") and not lic_expr:
                            lic_expr = line.split(":", 1)[1].strip()
                        elif line.startswith("License:") and not lic_legacy:
                            val = line.split(":", 1)[1].strip()
                            if len(val) <= 120:
                                lic_legacy = val
                except OSError:
                    pass
            lic_str = lic_expr or lic_legacy
            if not name:
                name = dist_info.name.rsplit("-", 1)[0]
            norm_key = name.lower().replace("_", "-")
            if norm_key in extracted:
                continue

            candidate_files: list[pathlib.Path] = []
            for child in sorted(dist_info.iterdir()):
                if child.is_file() and child.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE")):
                    candidate_files.append(child)
            lic_subdir = dist_info / "licenses"
            if lic_subdir.is_dir():
                for child in sorted(lic_subdir.rglob("*")):
                    if child.is_file():
                        candidate_files.append(child)

            texts: list[tuple[str, str]] = []
            for fpath in candidate_files:
                try:
                    if fpath.stat().st_size <= 120_000:
                        body = fpath.read_text(encoding="utf-8", errors="ignore").strip()
                        if body:
                            rel_label = fpath.relative_to(dist_info).as_posix()
                            texts.append((rel_label, body))
                except OSError:
                    continue

            if texts:
                extracted[norm_key] = {
                    "ecosystem": "pypi",
                    "name": name,
                    "version": version,
                    "license": lic_str,
                    "files": texts,
                }
    return extracted


def generate_third_party_notices(repo_dir: pathlib.Path, result: dict[str, Any]) -> str:
    """
    Generate a procurement-ready THIRD_PARTY_NOTICES.txt containing:
    1. Compliance alert header if any BLOCKED copyleft/proprietary dependencies are unresolved.
    2. Full verbatim LICENSE / COPYING / NOTICE texts extracted from local node_modules & .venv.
    3. Declared dependency attribution ledger for packages present in manifests/lockfiles
       whose local distribution files were not installed on disk during the scan.
    """
    target_name = str(result.get("full_name") or repo_dir.name)
    now_str = _utc_iso_z()
    blocked = result.get("blocked_dependencies") or []
    inventory = _collect_component_inventory(result)

    installed_npm = _scan_installed_node_notices(repo_dir) if repo_dir.is_dir() else {}
    installed_pypi = _scan_installed_python_notices(repo_dir) if repo_dir.is_dir() else {}

    lines: list[str] = [
        "================================================================================",
        f"THIRD-PARTY SOFTWARE NOTICES AND INFORMATION — {target_name}",
        f"Generated by {TOOL_VENDOR} ({TOOL_NAME} v{TOOL_VERSION}) on {now_str}",
        "================================================================================",
        "",
    ]

    if blocked:
        lines.extend(
            [
                "*** COMPLIANCE BLOCKER WARNING ***",
                f"This scan detected {len(blocked)} BLOCKED copyleft/proprietary dependency trap(s):",
                *[f"  - {d['package']} ({d['ecosystem']}): {d['license']}" for d in blocked],
                "Remediate or replace blocked packages before distributing proprietary builds.",
                "================================================================================",
                "",
            ]
        )

    verbatim_records: list[dict[str, Any]] = []
    seen_verbatim: set[tuple[str, str]] = set()
    uninstalled_ledger: list[dict[str, str]] = []

    for comp in inventory:
        eco = comp["ecosystem"]
        low = comp["name"].lower()
        hit = None
        if eco == "npm":
            hit = installed_npm.get(low)
        elif eco == "pypi":
            hit = installed_pypi.get(low.replace("_", "-"))

        if hit is not None:
            vkey = (eco, hit["name"].lower())
            if vkey not in seen_verbatim:
                seen_verbatim.add(vkey)
                merged = {
                    **hit,
                    "version": comp["version"] or hit["version"],
                    "license": comp["license"] or hit["license"],
                }
                verbatim_records.append(merged)
        else:
            uninstalled_ledger.append(comp)

    for eco_label, store in (("npm", installed_npm), ("pypi", installed_pypi)):
        for _, hit in sorted(store.items()):
            vkey = (eco_label, hit["name"].lower())
            if vkey not in seen_verbatim:
                seen_verbatim.add(vkey)
                verbatim_records.append(hit)

    lines.append(f"SECTION 1: VERBATIM THIRD-PARTY LICENSE & NOTICE TEXTS ({len(verbatim_records)} packages)")
    lines.append("--------------------------------------------------------------------------------")
    lines.append("")

    if verbatim_records:
        for rec in verbatim_records:
            ver_part = f" @ {rec['version']}" if rec.get("version") else ""
            lic_part = f" [{rec['license']}]" if rec.get("license") else ""
            lines.append("--------------------------------------------------------------------------------")
            lines.append(f"Package: {rec['name']}{ver_part} ({rec['ecosystem']}){lic_part}")
            lines.append("--------------------------------------------------------------------------------")
            for fname, body in rec["files"]:
                lines.append(f"--- Begin {fname} ---")
                lines.append(body)
                lines.append(f"--- End {fname} ---")
                lines.append("")
    else:
        lines.append(
            "No local node_modules/ or .venv/*.dist-info license files were present on disk during scan."
        )
        lines.append(
            "Install dependencies locally (e.g., `npm ci` or `uv sync`) and re-run `--emit-notices` "
            "prior to binary/container distribution to bundle full verbatim license texts."
        )
        lines.append("")

    lines.append(
        f"SECTION 2: DECLARED DEPENDENCY ATTRIBUTION LEDGER ({len(uninstalled_ledger)} lockfile/manifest packages without local disk files)"
    )
    lines.append("--------------------------------------------------------------------------------")
    if uninstalled_ledger:
        for comp in uninstalled_ledger:
            ver = comp["version"] or "unspecified"
            lic = comp["license"] or "UNVERIFIED"
            lines.append(f"- {comp['name']} @ {ver} ({comp['ecosystem']}) — License: {lic} — {comp['purl']}")
    else:
        lines.append("All inventoried dependencies had verbatim license texts extracted in Section 1.")

    lines.append("")
    return "\n".join(lines)


def render_github_pr_summary(result: dict[str, Any]) -> str:
    """Render a compact, high-signal Markdown block for GitHub Actions $GITHUB_STEP_SUMMARY."""
    status = str(result.get("legal_status") or "UNKNOWN")
    blocked = result.get("blocked_dependencies") or []
    caution = result.get("caution_dependencies") or []
    unresolved = result.get("unresolved_dependencies") or []

    badge = (
        "PASS"
        if status == "PASS_COMMERCIAL_SAFE"
        else ("BLOCKED" if status.startswith("BLOCKED_") else "CAUTION")
    )
    lines = [
        f"## ShipSafe OSS Compliance PR Gate — `{badge}` (`{status}`)",
        "",
        f"- **Declared Manifest Deps:** `{result.get('runtime_dep_count', 0)}` | **Transitive Lockfile Deps:** `{result.get('transitive_dep_count', 0)}` | **Live Registry Checked:** `{result.get('registry_deps_checked', 0)}`",
        f"- **Blocked Traps:** `{len(blocked)}` | **LGPL / Caution:** `{len(caution)}` | **Unresolved:** `{len(unresolved)}`",
        "",
    ]

    if blocked:
        lines.extend(
            [
                "### Blocked Copyleft / Proprietary Traps & Drop-In Permissive Replacements",
                "| Trap Package | Ecosystem | Blocked License | Drop-In MIT / Apache-2.0 / BSD Replacement |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for d in blocked:
            reps = d.get("safe_replacements") or []
            rep_md = (
                "<br>".join(f"**`{r['name']}`** (`{r['license']}`) — {r['migration_note']}" for r in reps)
                if reps
                else "_Manual remediation required_"
            )
            lines.append(f"| `{d['package']}` | `{d['ecosystem']}` | `{d['license']}` | {rep_md} |")
        lines.append("")

    if caution:
        lines.extend(
            [
                "### Caution — LGPL / Dynamic-Linking Review",
                "| Package | Ecosystem | License | Guidance |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for d in caution[:20]:
            reps = d.get("safe_replacements") or []
            note = (
                "; ".join(f"`{r['name']}` ({r['license']})" for r in reps)
                if reps
                else "Verify dynamic linking & relinking compliance"
            )
            lines.append(f"| `{d['package']}` | `{d['ecosystem']}` | `{d['license']}` | {note} |")
        lines.append("")

    intel_block = _render_intel_pr_block(result)
    if intel_block:
        lines.extend([intel_block, ""])

    lines.extend(["---", f"*{SHORT_DISCLAIMER}*"])
    return "\n".join(lines)


def _render_intel_pr_block(result: dict[str, Any]) -> str:
    """Compact Markdown block for OPP-13 static container/IaC/native/header/agent intel."""
    dockerfiles = result.get("dockerfile_analysis") or []
    compose_files = result.get("docker_compose_analysis") or []
    tf = result.get("terraform_analysis") or {}
    cpp = result.get("cpp_analysis") or {}
    vh = result.get("vendored_copyleft_headers") or {}
    agent = result.get("agent_instruction_scan") or {}
    infra_findings = result.get("infra_findings") or []
    has_intel = any(
        [
            dockerfiles,
            compose_files,
            tf,
            cpp,
            vh,
            agent,
            infra_findings,
            result.get("component_intel_inventory"),
        ]
    )
    if not has_intel:
        return ""
    lines = [
        "### Static Component & Agent-Instruction Intel (Offline)",
        f"- **Dockerfiles:** `{len(dockerfiles)}` | **Compose files:** `{len(compose_files)}` | **Infra findings:** `{len(infra_findings)}`",
        f"- **Terraform providers:** `{len(tf.get('providers') or [])}` | **Terraform modules:** `{len(tf.get('modules') or [])}`",
        f"- **C/C++ native deps:** `{cpp.get('cpp_dep_count', 0)}` across `{', '.join(cpp.get('files_scanned') or []) or 'none'}`",
        f"- **Vendored GPL/AGPL source headers:** `{len(vh.get('blocked_headers') or [])}` blocked / `{len(vh.get('caution_headers') or [])}` LGPL caution (of `{vh.get('files_scanned', 0)}` files)",
        f"- **Agent instructions verdict:** `{agent.get('verdict', 'SAFE_AGENT_INSTRUCTIONS')}` ({len(agent.get('findings') or [])} findings in `{', '.join(agent.get('files_scanned') or []) or 'no files'}`)",
    ]
    for f in (infra_findings[:5] if infra_findings else []):
        lines.append(
            f"  - `[{str(f.get('severity', 'low')).upper()}]` `{f.get('rule_id')}` at `{f.get('file')}:{f.get('line', 0)}`: {f.get('message')}"
        )
    for f in (agent.get("findings") or [])[:5]:
        lines.append(
            f"  - `[{str(f.get('severity', 'low')).upper()}]` `{f.get('rule_id')}` at `{f.get('file')}:{f.get('line', 0)}`: {f.get('message')}"
        )
    return "\n".join(lines)


def _exec_verdict_copy(status: str, blocked_cnt: int, caution_cnt: int) -> tuple[str, str, str]:
    if status == "PASS_COMMERCIAL_SAFE":
        return (
            "CLEARED FOR COMMERCIAL HANDOFF",
            "#065f46",
            "No copyleft (AGPL/GPL/SSPL) or proprietary dependency traps were detected. "
            "Standard permissive attribution obligations (copyright & NOTICE retention) apply.",
        )
    if status.startswith("BLOCKED_"):
        return (
            "ACTION REQUIRED BEFORE HANDOFF",
            "#991b1b",
            f"{blocked_cnt} blocked copyleft or proprietary dependency trap(s) detected. "
            "Replace flagged packages with the permissive alternatives below before commercial distribution or M&A closing.",
        )
    return (
        "CONDITIONAL REVIEW (LGPL / MANUAL CHECK)",
        "#92400e",
        f"{caution_cnt} LGPL or review item(s) detected. Confirm dynamic-linking compliance "
        "or swap with permissive alternatives before enterprise handoff.",
    )


_OSV_ECOSYSTEM_MAP: dict[str, str] = {
    "npm": "npm",
    "pypi": "PyPI",
    "crates": "crates.io",
    "gomod": "Go",
}
_OSV_VULN_CACHE: dict[str, dict[str, Any]] = {}
_OSV_CACHE_LOCK = threading.Lock()
_CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_CISA_KEV_CACHE_FILE = pathlib.Path(tempfile.gettempdir()) / "shipsafe_cisa_kev_cache.json"
_CISA_KEV_TTL_SECONDS = 86400


def _fetch_cisa_kev_json(timeout: int = 12) -> dict[str, Any]:
    req = urllib.request.Request(_CISA_KEV_URL, headers={"User-Agent": "ShipSafe-OSS/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def load_cisa_kev_catalog(
    check_registries: bool = True,
    cache_path: pathlib.Path | None = None,
    ttl_seconds: int = _CISA_KEV_TTL_SECONDS,
) -> tuple[str, dict[str, dict[str, Any]]]:
    """Load CISA KEV catalog (24h local file cache; skipped under --no-registries)."""
    if not check_registries:
        return "skipped (offline)", {}

    cache_path = cache_path or _CISA_KEV_CACHE_FILE

    raw_data: dict[str, Any] | None = None
    if cache_path.exists():
        try:
            age = time.time() - cache_path.stat().st_mtime
            if age < ttl_seconds:
                raw_data = json.loads(cache_path.read_text(encoding="utf-8"))
        except Exception:
            raw_data = None

    if raw_data is None:
        try:
            raw_data = _fetch_cisa_kev_json()
            try:
                cache_path.write_text(json.dumps(raw_data), encoding="utf-8")
            except Exception:
                pass
        except Exception:
            return "unavailable (network/API error)", {}

    kev_map: dict[str, dict[str, Any]] = {}
    for entry in raw_data.get("vulnerabilities") or []:
        if not isinstance(entry, dict):
            continue
        cve_id = str(entry.get("cveID") or "").strip().upper()
        if not cve_id:
            continue
        kev_map[cve_id] = {
            "cveID": cve_id,
            "dueDate": str(entry.get("dueDate") or ""),
            "knownRansomwareCampaignUse": str(entry.get("knownRansomwareCampaignUse") or "Unknown"),
            "cwes": [str(c) for c in (entry.get("cwes") or [])],
            "forensicTriage": entry.get("forensicTriage"),
        }
    return "checked", kev_map

_PLATFORM_BINARY_SUFFIX_RE = re.compile(
    r"-(?:darwin|linux|linuxmusl|win32|freebsd|openbsd|sunos|android)-(?:arm64|x64|x86_64|ia32|arm|riscv64|ppc64le|ppc64|s390x)(?:-(?:gnu|musl|msvc))?$",
    re.IGNORECASE,
)


def _group_dependency_findings(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse repeated OS/arch platform-binary variants (e.g. @img/sharp-libvips-*) into one clean entry."""
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    order: list[tuple[str, str, str]] = []
    for item in items:
        pkg = str(item.get("package") or "")
        eco = str(item.get("ecosystem") or "")
        lic = str(item.get("license") or "")
        base = _PLATFORM_BINARY_SUFFIX_RE.sub("-*", pkg)
        key = (eco, base, lic)
        if key not in grouped:
            grouped[key] = []
            order.append(key)
        grouped[key].append(item)

    out: list[dict[str, Any]] = []
    for eco, base, lic in order:
        bucket = grouped[(eco, base, lic)]
        if len(bucket) >= 2 and base.endswith("-*"):
            rep = dict(bucket[0])
            rep["package"] = f"{base} ({len(bucket)} platform binaries)"
            rep["grouped_count"] = len(bucket)
            out.append(rep)
        else:
            for item in bucket:
                entry = dict(item)
                entry["grouped_count"] = 1
                out.append(entry)
    return out


def _clean_osv_version(ver: str) -> str:
    v = str(ver or "").strip()
    if not v or any(ch in v for ch in ("*", ">", "<", "=", "~", "^", " ", ",")):
        return ""
    return v


def _osv_post_json(url: str, body: dict[str, Any], timeout: int = 12) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "ShipSafe-OSS/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _osv_get_vuln_detail(vuln_id: str, timeout: int = 10) -> dict[str, Any]:
    with _OSV_CACHE_LOCK:
        if vuln_id in _OSV_VULN_CACHE:
            return _OSV_VULN_CACHE[vuln_id]
    url = f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(vuln_id, safe='')}"
    req = urllib.request.Request(url, headers={"User-Agent": "ShipSafe-OSS/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return {"id": vuln_id, "summary": "", "severity": "UNKNOWN", "aliases": []}

    sev = ""
    for s in data.get("severity") or []:
        if isinstance(s, dict) and s.get("score"):
            sev = str(s.get("type") or "CVSS") + ":" + str(s.get("score"))
            break
    if not sev:
        db_spec = data.get("database_specific") or {}
        if isinstance(db_spec, dict) and db_spec.get("severity"):
            sev = str(db_spec["severity"])
    detail = {
        "id": vuln_id,
        "summary": str(data.get("summary") or data.get("details") or "")[:160],
        "severity": sev or "UNSPECIFIED",
        "aliases": [str(a) for a in (data.get("aliases") or [])[:4]],
    }
    with _OSV_CACHE_LOCK:
        _OSV_VULN_CACHE[vuln_id] = detail
    return detail


def query_osv_vulnerabilities(
    dependency_inventory: list[dict[str, Any]],
    check_registries: bool = True,
    max_vuln_details: int = 40,
) -> dict[str, Any]:
    """Query api.osv.dev/v1/querybatch (package + version only) and fetch details for matched IDs."""
    if not check_registries:
        return {
            "osv_status": "skipped (offline)",
            "osv_checked_count": 0,
            "osv_vuln_count": None,
            "osv_kev_count": None,
            "kev_status": "skipped (offline)",
            "osv_vulnerabilities": [],
            "osv_error": None,
        }

    queries: list[dict[str, Any]] = []
    meta_list: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in dependency_inventory:
        eco_raw = str(item.get("ecosystem") or "").lower()
        osv_eco = _OSV_ECOSYSTEM_MAP.get(eco_raw, "")
        pkg = str(item.get("package") or "").strip()
        ver = _clean_osv_version(str(item.get("version") or ""))
        if not osv_eco or not pkg or not ver:
            continue
        key = (osv_eco, pkg, ver)
        if key in seen:
            continue
        seen.add(key)
        # Pass package + version only (never both version and versioned purl)
        queries.append({"package": {"name": pkg, "ecosystem": osv_eco}, "version": ver})
        meta_list.append({"package": pkg, "ecosystem": eco_raw, "version": ver})

    if not queries:
        return {
            "osv_status": "checked",
            "osv_checked_count": 0,
            "osv_vuln_count": 0,
            "osv_kev_count": 0,
            "kev_status": "checked",
            "osv_vulnerabilities": [],
            "osv_error": None,
        }

    matched_pairs: list[tuple[dict[str, str], str]] = []
    try:
        chunk_size = 500
        for start in range(0, len(queries), chunk_size):
            q_chunk = queries[start : start + chunk_size]
            m_chunk = meta_list[start : start + chunk_size]
            resp = _osv_post_json("https://api.osv.dev/v1/querybatch", {"queries": q_chunk})
            results = resp.get("results") or []
            for idx, r in enumerate(results):
                if idx >= len(m_chunk) or not isinstance(r, dict):
                    continue
                for v in r.get("vulns") or []:
                    vid = str(v.get("id") or "").strip()
                    if vid:
                        matched_pairs.append((m_chunk[idx], vid))
                npt = r.get("next_page_token")
                # Handle next_page_token pagination per query if OSV returns >1 page
                pages = 0
                while npt and pages < 3:
                    pages += 1
                    paged_q = dict(q_chunk[idx])
                    paged_q["page_token"] = npt
                    p_resp = _osv_post_json("https://api.osv.dev/v1/querybatch", {"queries": [paged_q]})
                    p_res = (p_resp.get("results") or [{}])[0]
                    for v in p_res.get("vulns") or []:
                        vid = str(v.get("id") or "").strip()
                        if vid:
                            matched_pairs.append((m_chunk[idx], vid))
                    npt = p_res.get("next_page_token")
    except Exception as exc:
        # Never report 0 CVEs when OSV transport/API fails
        return {
            "osv_status": "unavailable (API/network error)",
            "osv_checked_count": 0,
            "osv_vuln_count": None,
            "osv_kev_count": None,
            "kev_status": "not run",
            "osv_vulnerabilities": [],
            "osv_error": str(exc),
        }

    unique_ids = list(dict.fromkeys(vid for _, vid in matched_pairs))[:max_vuln_details]
    details_map: dict[str, dict[str, Any]] = {}
    if unique_ids:
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            for det in pool.map(_osv_get_vuln_detail, unique_ids):
                details_map[det["id"]] = det

    kev_status, kev_map = load_cisa_kev_catalog(check_registries=check_registries) if matched_pairs else ("checked", {})

    vulns_out: list[dict[str, Any]] = []
    kev_count = 0
    for pkg_meta, vid in matched_pairs:
        det = details_map.get(vid, {"id": vid, "summary": "", "severity": "UNSPECIFIED", "aliases": []})
        candidate_cves = [vid.upper()] + [str(a).upper() for a in (det.get("aliases") or [])]
        kev_entry = next((kev_map[c] for c in candidate_cves if c in kev_map), None)
        if kev_entry:
            kev_count += 1
        vulns_out.append(
            {
                "id": vid,
                "aliases": det["aliases"],
                "package": pkg_meta["package"],
                "ecosystem": pkg_meta["ecosystem"],
                "version": pkg_meta["version"],
                "severity": det["severity"],
                "summary": det["summary"],
                "kev_match": bool(kev_entry),
                "kev_due_date": kev_entry["dueDate"] if kev_entry else None,
                "kev_ransomware": kev_entry["knownRansomwareCampaignUse"] if kev_entry else None,
                "kev_cwes": kev_entry["cwes"] if kev_entry else [],
                "kev_forensic_triage": kev_entry["forensicTriage"] if kev_entry else None,
            }
        )

    return {
        "osv_status": "checked",
        "osv_checked_count": len(queries),
        "osv_vuln_count": len(vulns_out),
        "osv_kev_count": kev_count if kev_status == "checked" else None,
        "kev_status": kev_status,
        "osv_vulnerabilities": vulns_out,
        "osv_error": None,
    }


def _format_osv_metric(result: dict[str, Any]) -> str:
    osv_status = str(result.get("osv_status") or "not run")
    osv_cnt = result.get("osv_vuln_count")
    kev_cnt = result.get("osv_kev_count")
    if osv_status == "checked" and osv_cnt is not None:
        kev_note = f" — **{kev_cnt} CISA KEV actively exploited**" if (kev_cnt or 0) > 0 else " (0 CISA KEV)"
        return f"`{osv_cnt}` ({result.get('osv_checked_count', 0)} packages checked){kev_note}"
    return f"`{osv_status}`"


def render_executive_summary_markdown(
    result: dict[str, Any], brand_name: str = ""
) -> str:
    """Render a clean 1-page plain-English Executive Compliance Summary in Markdown."""
    target_name = str(result.get("full_name") or "local-application")
    status = str(result.get("legal_status") or "UNKNOWN")
    policy_preset = str(result.get("policy_preset") or "default")
    blocked = _group_dependency_findings(result.get("blocked_dependencies") or [])
    caution = _group_dependency_findings(result.get("caution_dependencies") or [])
    raw_blocked_cnt = len(result.get("blocked_dependencies") or [])
    raw_caution_cnt = len(result.get("caution_dependencies") or [])
    unresolved = result.get("unresolved_dependencies") or []
    vulns = result.get("osv_vulnerabilities") or []
    lockfiles = ", ".join(result.get("lockfiles_parsed") or []) or "Manifests only"
    now_str = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    header_brand = brand_name.strip() or TOOL_VENDOR
    verdict_title, _, verdict_summary = _exec_verdict_copy(status, raw_blocked_cnt, raw_caution_cnt)

    lines = [
        f"# Executive Open-Source Compliance Summary — {target_name}",
        "",
        f"**Prepared By:** {header_brand}" + (" _(Powered by ShipSafe OSS)_" if brand_name.strip() else ""),
        f"**Generated:** `{now_str}` | **Policy Preset:** `{policy_preset}` | **Scan Privacy:** `100% Local (Zero Source Code Uploaded)`",
        "",
        f"## Verdict: {verdict_title} (`{status}`)",
        verdict_summary,
        "",
        "## Audit Snapshot",
        "| Metric | Result |",
        "| :--- | :--- |",
        f"| **Active Policy Preset** | `{policy_preset}` |",
        f"| **Declared / Transitive Dependencies** | `{result.get('runtime_dep_count', 0)}` declared / `{result.get('transitive_dep_count', 0)}` transitive (`{lockfiles}`) |",
        f"| **Blocked Copyleft / Proprietary Traps** | `{raw_blocked_cnt}` |",
        f"| **LGPL / Caution Items** | `{raw_caution_cnt}` |",
        f"| **Known Vulnerabilities (OSV.dev)** | {_format_osv_metric(result)} |",
        f"| **Unresolved Registry Lookups** | `{len(unresolved)}` |",
        f"| **Root License File** | `{result.get('verified_file_license') or 'Proprietary / No OSS LICENSE file'}` |",
        "",
        "## Key Findings & Next Actions",
    ]

    if blocked:
        for d in blocked[:5]:
            reps = d.get("safe_replacements") or []
            rep_note = (
                f" -> Recommended swap: `{reps[0]['name']}` ({reps[0]['license']})"
                if reps
                else " -> Manual replacement required"
            )
            lines.append(f"- **BLOCKED:** `{d['package']}` (`{d['ecosystem']}`, `{d['license']}`){rep_note}")
        if len(blocked) > 5:
            lines.append(f"- _...and {len(blocked) - 5} additional blocked items in full report._")
    elif caution:
        for d in caution[:5]:
            lines.append(f"- **CAUTION:** `{d['package']}` (`{d['ecosystem']}`, `{d['license']}`) — verify dynamic-linking compliance.")
        if len(caution) > 5:
            lines.append(f"- _...and {len(caution) - 5} additional caution items in full report._")
    else:
        lines.append("- **Clean Bill of Health:** 0 blocked copyleft traps and 0 LGPL caution items detected.")

    if vulns:
        kev_hits = [v for v in vulns if v.get("kev_match")]
        if kev_hits:
            lines.append("")
            lines.append(f"### URGENT: CISA KEV Actively Exploited Vulnerabilities (`{len(kev_hits)}`)")
            for v in kev_hits[:5]:
                lines.append(
                    f"- **[CISA KEV]** **`{v['id']}`** in `{v['package']}@{v['version']}` "
                    f"(Due: `{v.get('kev_due_date') or 'N/A'}`, Ransomware: `{v.get('kev_ransomware') or 'Unknown'}`, "
                    f"Forensic Triage: `{v.get('kev_forensic_triage')}`): {v['summary'] or 'See CISA KEV advisory'}"
                )
        lines.append("")
        lines.append(f"### Known OSV.dev Vulnerabilities (`{len(vulns)}`)")
        for v in vulns[:5]:
            kev_tag = " **[CISA KEV]**" if v.get("kev_match") else ""
            lines.append(
                f"- **`{v['id']}`**{kev_tag} in `{v['package']}@{v['version']}` (`{v['ecosystem']}`, `{v['severity']}`): {v['summary'] or 'See OSV advisory'}"
            )
        if len(vulns) > 5:
            lines.append(f"- _...and {len(vulns) - 5} additional advisories._")

    lines.extend(
        [
            "",
            "## Procurement & EU CRA Readiness Deliverables",
            "- Machine-readable **CycloneDX 1.5** & **SPDX 2.3** SBOMs + verbatim **`THIRD_PARTY_NOTICES.txt`** supported for EU CRA (Dec 11, 2027), SOC 2, and M&A diligence.",
        ]
    )
    intel_md = _render_intel_pr_block(result)
    if intel_md:
        lines.extend(["", intel_md])
    lines.extend(
        [
            "",
            "---",
            f"> **{LEGAL_EVIDENCE_DISCLAIMER}**",
            "",
        ]
    )
    return "\n".join(lines)


def render_executive_summary_html(
    result: dict[str, Any], brand_name: str = ""
) -> str:
    """Render a print-ready 1-page HTML Executive Compliance Summary (Ctrl+P -> PDF)."""
    target_name = html.escape(str(result.get("full_name") or "local-application"))
    status = str(result.get("legal_status") or "UNKNOWN")
    policy_preset = html.escape(str(result.get("policy_preset") or "default"))
    blocked = _group_dependency_findings(result.get("blocked_dependencies") or [])
    caution = _group_dependency_findings(result.get("caution_dependencies") or [])
    raw_blocked_cnt = len(result.get("blocked_dependencies") or [])
    raw_caution_cnt = len(result.get("caution_dependencies") or [])
    unresolved = result.get("unresolved_dependencies") or []
    vulns = result.get("osv_vulnerabilities") or []
    osv_status = str(result.get("osv_status") or "not run")
    osv_cnt = result.get("osv_vuln_count")
    osv_display = str(osv_cnt) if (osv_status == "checked" and osv_cnt is not None) else osv_status
    lockfiles = html.escape(", ".join(result.get("lockfiles_parsed") or []) or "Manifests only")
    now_str = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    clean_brand = brand_name.strip()
    header_brand = html.escape(clean_brand or TOOL_VENDOR)
    sub_brand = "Powered by ShipSafe OSS Compliance Engine" if clean_brand else "Automated Technical Compliance Dossier"
    verdict_title, verdict_color, verdict_summary = _exec_verdict_copy(status, raw_blocked_cnt, raw_caution_cnt)
    root_lic = html.escape(str(result.get("verified_file_license") or "Proprietary / No OSS LICENSE"))

    finding_rows: list[str] = []
    for d in blocked[:6]:
        reps = d.get("safe_replacements") or []
        swap = (
            f"Swap &rarr; <code>{html.escape(reps[0]['name'])}</code> ({html.escape(reps[0]['license'])})"
            if reps
            else "Manual replacement required"
        )
        finding_rows.append(
            f"<tr><td><span class='pill bad'>BLOCKED</span></td>"
            f"<td><code>{html.escape(str(d['package']))}</code> ({html.escape(str(d['ecosystem']))})</td>"
            f"<td><code>{html.escape(str(d['license']))}</code></td><td>{swap}</td></tr>"
        )
    if not blocked:
        for d in caution[:6]:
            finding_rows.append(
                f"<tr><td><span class='pill warn'>CAUTION</span></td>"
                f"<td><code>{html.escape(str(d['package']))}</code> ({html.escape(str(d['ecosystem']))})</td>"
                f"<td><code>{html.escape(str(d['license']))}</code></td>"
                f"<td>Verify dynamic-linking / LGPL obligations</td></tr>"
            )
    for v in vulns[:4]:
        badge_lbl = "CISA KEV" if v.get("kev_match") else "CVE"
        extra = (
            f" [Due: {html.escape(str(v.get('kev_due_date') or 'N/A'))}, Ransomware: {html.escape(str(v.get('kev_ransomware') or 'Unknown'))}]"
            if v.get("kev_match")
            else ""
        )
        finding_rows.append(
            f"<tr><td><span class='pill bad'>{badge_lbl}</span></td>"
            f"<td><code>{html.escape(str(v['package']))}@{html.escape(str(v['version']))}</code> ({html.escape(str(v['ecosystem']))})</td>"
            f"<td><code>{html.escape(str(v['id']))}</code></td>"
            f"<td>{html.escape(str(v.get('summary') or v.get('severity') or 'OSV advisory'))}{extra}</td></tr>"
        )
    if not finding_rows:
        finding_rows.append(
            "<tr><td><span class='pill ok'>CLEARED</span></td>"
            "<td colspan='3'>0 blocked copyleft traps and 0 LGPL caution dependencies detected.</td></tr>"
        )

    intel_md = _render_intel_pr_block(result)
    intel_html = ""
    if intel_md:
        intel_items = "".join(
            f"<li>{html.escape(line.strip().lstrip('- ').strip())}</li>"
            for line in intel_md.splitlines()[1:]
            if line.strip()
        )
        intel_html = (
            "<h2>Static Component &amp; Agent-Instruction Intel</h2>"
            f"<ul style='font-size:0.82rem;color:#334155;margin:0 0 14px 18px;'>{intel_items}</ul>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Executive Compliance Summary — {target_name}</title>
  <style>
    @page {{ size: A4; margin: 14mm; }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif; color: #111827; background: #f8fafc; padding: 24px; line-height: 1.45; }}
    .page {{ max-width: 820px; margin: 0 auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 28px 32px; }}
    .top {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 14px; margin-bottom: 18px; }}
    .brand {{ font-size: 1.15rem; font-weight: 800; color: #0f172a; }}
    .sub {{ font-size: 0.8rem; color: #64748b; }}
    .meta {{ text-align: right; font-size: 0.8rem; color: #475569; }}
    h1 {{ font-size: 1.35rem; margin-bottom: 12px; color: #0f172a; }}
    .verdict {{ border-left: 5px solid {verdict_color}; background: #f8fafc; padding: 12px 16px; border-radius: 6px; margin-bottom: 18px; }}
    .verdict-title {{ font-weight: 800; font-size: 1rem; color: {verdict_color}; margin-bottom: 4px; }}
    .verdict-desc {{ font-size: 0.9rem; color: #334155; }}
    .grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 18px; }}
    .stat {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 8px; text-align: center; }}
    .stat-v {{ font-size: 1.1rem; font-weight: 800; color: #0f172a; }}
    .stat-l {{ font-size: 0.72rem; color: #64748b; }}
    h2 {{ font-size: 0.95rem; text-transform: uppercase; letter-spacing: 0.05em; color: #475569; margin: 14px 0 8px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.84rem; margin-bottom: 16px; }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; }}
    th {{ background: #f1f5f9; color: #334155; font-weight: 700; }}
    .pill {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 0.72rem; font-weight: 700; }}
    .pill.ok {{ background: #d1fae5; color: #065f46; }}
    .pill.warn {{ background: #fef3c7; color: #92400e; }}
    .pill.bad {{ background: #fee2e2; color: #991b1b; }}
    .meta-row {{ font-size: 0.82rem; color: #475569; margin-bottom: 14px; }}
    .disclaimer {{ margin-top: 16px; padding-top: 12px; border-top: 1px solid #cbd5e1; font-size: 0.76rem; color: #64748b; }}
    @media print {{ body {{ background: #fff; padding: 0; }} .page {{ border: none; padding: 0; max-width: 100%; }} }}
  </style>
</head>
<body>
  <div class="page">
    <div class="top">
      <div>
        <div class="brand">{header_brand}</div>
        <div class="sub">{sub_brand}</div>
      </div>
      <div class="meta">
        <div><strong>Generated:</strong> {now_str}</div>
        <div><strong>Policy:</strong> <code>{policy_preset}</code> &bull; <strong>100% Local</strong></div>
      </div>
    </div>
    <h1>Executive Open-Source Compliance Summary: <code>{target_name}</code></h1>
    <div class="verdict">
      <div class="verdict-title">{verdict_title} ({html.escape(status)})</div>
      <div class="verdict-desc">{html.escape(verdict_summary)}</div>
    </div>
    <div class="grid">
      <div class="stat"><div class="stat-v">{result.get('runtime_dep_count', 0)} / {result.get('transitive_dep_count', 0)}</div><div class="stat-l">Declared / Transitive</div></div>
      <div class="stat"><div class="stat-v">{raw_blocked_cnt}</div><div class="stat-l">Blocked Traps</div></div>
      <div class="stat"><div class="stat-v">{raw_caution_cnt}</div><div class="stat-l">Caution (LGPL)</div></div>
      <div class="stat"><div class="stat-v">{html.escape(osv_display)}</div><div class="stat-l">OSV.dev CVEs</div></div>
      <div class="stat"><div class="stat-v">{len(unresolved)}</div><div class="stat-l">Unresolved</div></div>
    </div>
    <div class="meta-row"><strong>Lockfiles Parsed:</strong> {lockfiles} &bull; <strong>Root License:</strong> {root_lic} &bull; <strong>EU CRA (Dec 11, 2027):</strong> CycloneDX 1.5, SPDX 2.3 &amp; verbatim notices supported.</div>
    <h2>Priority Findings &amp; Remediation</h2>
    <table>
      <thead><tr><th>Status</th><th>Package</th><th>License / CVE</th><th>Recommended Action</th></tr></thead>
      <tbody>{''.join(finding_rows)}</tbody>
    </table>
    {intel_html}
    <div class="disclaimer"><strong>{html.escape(LEGAL_EVIDENCE_DISCLAIMER)}</strong></div>
  </div>
</body>
</html>
"""
