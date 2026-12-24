"""
Pure-stdlib Slopsquatting & AI-Hallucinated Package Firewall (OPP-09).

Checks packages before installation or during local audits for:
1. Non-existent packages (classic LLM hallucination / slopsquatting target)
2. Newly published packages (< 30 days old on npm / PyPI / crates.io)
3. Levenshtein edit-distance 1-2 typosquats against ShipSafe's vetted catalog
   (shipsafe_fts.db + safe_replacements.json + high-frequency ecosystem baseline)
"""

from __future__ import annotations

import datetime as dt
import json
import pathlib
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_FTS_DB = WORKSPACE_ROOT / "01_commercial_safe_catalog" / "shipsafe_fts.db"
DEFAULT_REPLACEMENTS = WORKSPACE_ROOT / "03_license_and_risk_alerts" / "safe_replacements.json"

# Baseline popular packages per ecosystem so typosquat checks work even without shipsafe_fts.db
_BASELINE_POPULAR: dict[str, set[str]] = {
    "npm": {
        "react", "react-dom", "next", "express", "lodash", "axios", "typescript",
        "vite", "tailwindcss", "zod", "prisma", "sharp", "pdfkit", "exceljs",
        "echarts", "chart.js", "quill", "jimp", "marked", "lucide-react",
    },
    "pypi": {
        "requests", "fastapi", "pydantic", "uvicorn", "django", "flask", "numpy",
        "pandas", "scipy", "httpx", "pytest", "sqlalchemy", "cryptography",
        "pypdf", "pypdfium2", "openpyxl", "pymysql", "asyncpg", "pillow", "boto3",
    },
    "crates": {
        "serde", "tokio", "reqwest", "clap", "anyhow", "thiserror", "axum",
        "sqlx", "regex", "chrono", "image", "iced", "egui", "tantivy", "plotters",
    },
}


def levenshtein_bounded(a: str, b: str, max_dist: int = 2) -> int:
    """Fast pure-Python Levenshtein distance with early exit above max_dist."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > max_dist:
        return max_dist + 1
    if la > lb:
        a, b = b, a
        la, lb = lb, la
    prev = list(range(la + 1))
    for j in range(1, lb + 1):
        bj = b[j - 1]
        curr = [j] + [0] * la
        row_min = j
        for i in range(1, la + 1):
            cost = 0 if a[i - 1] == bj else 1
            val = min(prev[i] + 1, curr[i - 1] + 1, prev[i - 1] + cost)
            curr[i] = val
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return max_dist + 1
        prev = curr
    return prev[la]


def load_vetted_package_names(
    ecosystem: str,
    fts_db: pathlib.Path = DEFAULT_FTS_DB,
    replacements_path: pathlib.Path = DEFAULT_REPLACEMENTS,
) -> set[str]:
    """Load vetted package names for an ecosystem from baseline, safe_replacements.json, and shipsafe_fts.db."""
    eco = ecosystem.lower().strip()
    names: set[str] = set(_BASELINE_POPULAR.get(eco, set()))

    if replacements_path.exists():
        try:
            data = json.loads(replacements_path.read_text(encoding="utf-8"))
        except Exception:
            data = {}
    elif replacements_path == DEFAULT_REPLACEMENTS:
        try:
            from starter_replacements import STARTER_REPLACEMENTS

            data = {"replacements": STARTER_REPLACEMENTS}
        except ImportError:
            data = {}
    else:
        data = {}

    if data:
        try:
            for trap_pkg, entry in (data.get("replacements") or {}).items():
                ecos = [str(e).lower() for e in (entry.get("ecosystems") or [])]
                if eco in ecos:
                    names.add(str(trap_pkg).lower().strip())
                    for r in entry.get("safe_replacements") or []:
                        if r.get("name"):
                            names.add(str(r["name"]).lower().strip())
        except Exception:
            pass

    if fts_db.exists() and eco in ("npm", "pypi", "gomod", "go"):
        col = {"npm": "npm_package", "pypi": "pypi_package", "gomod": "go_module", "go": "go_module"}[eco]
        try:
            con = sqlite3.connect(f"file:{fts_db}?mode=ro", uri=True)
            for (val,) in con.execute(f"SELECT DISTINCT {col} FROM repos WHERE {col} != '' AND has_any_trap = 0"):
                if val:
                    names.add(str(val).lower().strip())
            con.close()
        except Exception:
            pass

    return names


def _parse_iso_dt(raw: str) -> dt.datetime | None:
    s = str(raw or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed
    except ValueError:
        return None


def _fetch_registry_package_meta(ecosystem: str, package_name: str, timeout: int = 8) -> dict[str, Any]:
    """Check package existence and creation timestamp on npm / PyPI / crates.io."""
    eco = ecosystem.lower().strip()
    pkg = package_name.strip()
    headers = {"User-Agent": "ShipSafe-OSS-Slopsquat-Firewall/1.0"}

    if eco == "npm":
        url = f"https://registry.npmjs.org/{urllib.parse.quote(pkg, safe='@/')}"
    elif eco == "pypi":
        url = f"https://pypi.org/pypi/{urllib.parse.quote(pkg, safe='')}/json"
    elif eco == "crates":
        url = f"https://crates.io/api/v1/crates/{urllib.parse.quote(pkg, safe='')}"
    else:
        return {"checked": False, "exists": None, "created_at": None, "error": f"unsupported ecosystem: {eco}"}

    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"checked": True, "exists": False, "created_at": None, "error": None}
        return {"checked": False, "exists": None, "created_at": None, "error": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"checked": False, "exists": None, "created_at": None, "error": str(exc)}

    created_raw = ""
    if eco == "npm":
        created_raw = str((data.get("time") or {}).get("created") or "")
    elif eco == "pypi":
        releases = data.get("releases") or {}
        earliest: dt.datetime | None = None
        for files in releases.values():
            for f in files or []:
                ts = _parse_iso_dt(f.get("upload_time_iso_8601") or f.get("upload_time") or "")
                if ts and (earliest is None or ts < earliest):
                    earliest = ts
        if earliest:
            created_raw = earliest.isoformat()
    elif eco == "crates":
        created_raw = str((data.get("crate") or {}).get("created_at") or "")

    return {"checked": True, "exists": True, "created_at": created_raw or None, "error": None}


def check_package_slopsquatting(
    ecosystem: str,
    package_name: str,
    check_registries: bool = True,
    min_age_days: int = 30,
    vetted_names: set[str] | None = None,
    fts_db: pathlib.Path = DEFAULT_FTS_DB,
    replacements_path: pathlib.Path = DEFAULT_REPLACEMENTS,
) -> dict[str, Any]:
    """Evaluate a package for hallucination (404), young age (<30d), and edit-distance 1-2 typosquatting."""
    eco = ecosystem.lower().strip()
    pkg_norm = package_name.lower().strip()
    known = vetted_names if vetted_names is not None else load_vetted_package_names(eco, fts_db, replacements_path)

    typosquats: list[dict[str, Any]] = []
    if pkg_norm not in known and len(pkg_norm) >= 4:
        for cand in sorted(known):
            if len(cand) < 4:
                continue
            max_d = 1 if len(pkg_norm) <= 5 else 2
            dist = levenshtein_bounded(pkg_norm, cand, max_dist=max_d)
            if 1 <= dist <= max_d:
                typosquats.append({"similar_to": cand, "edit_distance": dist})
                if len(typosquats) >= 5:
                    break

    reasons: list[str] = []
    exists: bool | None = None
    age_days: int | None = None
    registry_status = "skipped (offline)"

    if check_registries:
        meta = _fetch_registry_package_meta(eco, package_name)
        if meta["checked"]:
            registry_status = "checked"
            exists = meta["exists"]
            if exists is False:
                reasons.append("NON_EXISTENT_PACKAGE_HALLUCINATION_RISK")
            elif meta["created_at"]:
                created_dt = _parse_iso_dt(meta["created_at"])
                if created_dt is not None:
                    age_days = max(0, (dt.datetime.now(dt.timezone.utc) - created_dt).days)
                    if age_days < min_age_days:
                        reasons.append(f"NEW_PACKAGE_AGE_{age_days}D_LT_{min_age_days}D")
        else:
            registry_status = f"unavailable ({meta['error']})"

    if typosquats:
        reasons.append(
            "TYPOSQUAT_SIMILAR_TO:" + ",".join(t["similar_to"] for t in typosquats[:3])
        )

    if exists is False or (typosquats and (age_days is not None and age_days < min_age_days)):
        verdict = "BLOCKED_SLOPSQUAT_OR_HALLUCINATED"
    elif typosquats or (age_days is not None and age_days < min_age_days):
        verdict = "CAUTION_SLOPSQUAT_REVIEW"
    else:
        verdict = "SAFE"

    return {
        "ecosystem": eco,
        "package": package_name,
        "verdict": verdict,
        "registry_status": registry_status,
        "exists": exists,
        "age_days": age_days,
        "typosquat_candidates": typosquats,
        "reasons": reasons,
    }
