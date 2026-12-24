"""
Phase 2 Deep Legal & Buildability Scanner:
Shallow-clones (or inspects local directories of) top breakout candidates to:
1. Verify actual LICENSE file SPDX text matches permissive allowlist.
2. Scan README / NOTICE files for non-commercial, BSL/SSPL, or mirror clauses.
3. Parse runtime dependencies (package.json, requirements.txt, pyproject.toml,
   Cargo.toml, go.mod) and detect hidden GPL/AGPL/SSPL/BSL/CC-BY-NC packages
   via offline known-copyleft rules + live PyPI/npm/crates.io metadata checks.
4. Fingerprint build readiness (Docker, tests, lockfiles, standalone modules).

Writes results to 01_commercial_safe_catalog/verified_top_picks.json.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime as dt
import json
import os
import pathlib
import re
import shutil
import sys
import stat
import tempfile
import threading
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from disclaimer import FULL_DISCLAIMER, SHORT_DISCLAIMER

SHIPSAFE_VERSION = "1.0.1"
WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parent.parent
CATALOG_DIR = WORKSPACE_ROOT / "01_commercial_safe_catalog"
VIRAL_DIR = WORKSPACE_ROOT / "02_viral_and_breakout_signals"
ALERTS_DIR = WORKSPACE_ROOT / "03_license_and_risk_alerts"
DEFAULT_INPUT_CSV = VIRAL_DIR / "weekly_breakouts.csv"
DEFAULT_OUTPUT_JSON = CATALOG_DIR / "verified_top_picks.json"
SAFE_REPLACEMENTS_JSON = ALERTS_DIR / "safe_replacements.json"


def _read_text_utf8(path: pathlib.Path) -> str:
    """Read UTF-8 text while tolerating a leading BOM from Windows tools/editors."""
    return path.read_text(encoding="utf-8-sig", errors="ignore")


# High-frequency real-world copyleft / commercial-restricted runtime packages
# frequently imported inside otherwise MIT/Apache repositories.
KNOWN_RESTRICTED_PACKAGES: dict[str, str] = {
    "ultralytics": "AGPL-3.0",
    "pymupdf": "AGPL-3.0",
    "fitz": "AGPL-3.0",
    "pyqt5": "GPL-3.0",
    "pyqt6": "GPL-3.0",
    "mysqlclient": "GPL-2.0",
    "pymysql-gpl": "GPL-2.0",
    "ghostscript": "AGPL-3.0",
    "python-nmap": "GPL-3.0",
    "pdfplumber-agpl": "AGPL-3.0",
    "celery-gpl": "GPL-3.0",
    "unrar": "UnRAR-Proprietary",
    "minio": "AGPL-3.0",
    "github.com/minio/minio": "AGPL-3.0",
    "github.com/unidoc/unipdf": "AGPL-3.0",
    "mongodb-sspl": "SSPL-1.0",
    "redis-stack": "RSALv2/SSPLv1",
    "highcharts": "Proprietary-Commercial",
}

_LIVE_REGISTRY_ECOSYSTEMS = {"pypi", "npm", "crates"}
_REGISTRY_LICENSE_CACHE: dict[tuple[str, str], str | None] = {}
_REGISTRY_CACHE_LOCK = threading.Lock()


def clear_registry_cache() -> None:
    with _REGISTRY_CACHE_LOCK:
        _REGISTRY_LICENSE_CACHE.clear()

README_RESTRICTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("NON_COMMERCIAL_CLAUSE", re.compile(r"\bnon-commercial\s+(use\s+only|license|purposes\s+only)\b", re.I)),
    ("CC_BY_NC", re.compile(r"\bcc[- ]by[- ]nc\b", re.I)),
    ("COMMONS_CLAUSE", re.compile(r"\bcommons\s+clause\b", re.I)),
    ("BSL_LICENSE", re.compile(r"\bbusiness\s+source\s+license\b|\bbusl-1\.1\b", re.I)),
    ("SSPL_LICENSE", re.compile(r"\bserver\s+side\s+public\s+license\b", re.I)),
    ("COMMERCIAL_LICENSE_REQUIRED", re.compile(r"\bcommercial\s+license\s+(is\s+)?required\b", re.I)),
    ("UNOFFICIAL_MIRROR", re.compile(r"(\bmirror\s+of\b|\bunofficial\s+mirror\b|全量镜像|二开要求)", re.I)),
]

LICENSE_SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
    ("AGPL", re.compile(r"GNU\s+AFFERO\s+GENERAL\s+PUBLIC\s+LICENSE", re.I)),
    ("SSPL", re.compile(r"Server\s+Side\s+Public\s+License", re.I)),
    ("BSL", re.compile(r"Business\s+Source\s+License", re.I)),
    ("COMMONS_CLAUSE", re.compile(r"Commons\s+Clause\s+License\s+Condition", re.I)),
    ("LGPL", re.compile(r"GNU\s+LESSER\s+GENERAL\s+PUBLIC\s+LICENSE", re.I)),
    ("GPL", re.compile(r"GNU\s+GENERAL\s+PUBLIC\s+LICENSE", re.I)),
    ("Apache-2.0", re.compile(r"Apache\s+License[\s\S]{0,80}Version\s+2\.0", re.I)),
    ("MIT", re.compile(r"Permission\s+is\s+hereby\s+granted,\s+free\s+of\s+charge", re.I)),
    ("BSD", re.compile(r"Redistribution\s+and\s+use\s+in\s+source\s+and\s+binary\s+forms", re.I)),
    ("ISC", re.compile(r"Permission\s+to\s+use,\s+copy,\s+modify,\s+and/or\s+distribute\s+this\s+software", re.I)),
    ("Unlicense", re.compile(r"This\s+is\s+free\s+and\s+unencumbered\s+software\s+released\s+into\s+the\s+public\s+domain", re.I)),
    ("CC0-1.0", re.compile(r"CC0\s+1\.0\s+Universal", re.I)),
]

BLOCKED_FILE_LICENSES = {"AGPL", "GPL", "SSPL", "BSL", "COMMONS_CLAUSE", "LGPL"}


def _on_rm_error(func: Any, path: str, _exc_info: Any) -> None:
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except Exception:
        pass


def classify_license_expression(expr: str) -> str:
    """Return 'SAFE', 'CAUTION_LGPL', 'BLOCKED', or 'UNKNOWN' for an SPDX/freeform string."""
    if not expr:
        return "UNKNOWN"
    norm = expr.strip()
    upper = norm.upper()

    # Dual-licensed with a permissive option (e.g. "MIT OR GPL-3.0", "Apache-2.0 / MIT") is safe
    if re.search(r"\b(OR|/)\b", upper) and any(
        p in upper for p in ("MIT", "APACHE", "BSD", "ISC", "UNLICENSE", "0BSD", "ZLIB", "PSF")
    ):
        if "COMMONS CLAUSE" not in upper:
            return "SAFE"

    if any(
        bad in upper
        for bad in (
            "AGPL",
            "SSPL",
            "BSL",
            "BUSL",
            "COMMONS CLAUSE",
            "CC-BY-NC",
            "CC-BY-SA",
            "NON-COMMERCIAL",
            "PROPRIETARY",
            "UNRAR",
        )
    ):
        return "BLOCKED"

    if "LGPL" in upper or "LESSER GENERAL PUBLIC" in upper:
        return "CAUTION_LGPL"

    if re.search(r"\bGPL\b|GPL-[23]|GENERAL PUBLIC LICENSE", upper):
        return "BLOCKED"

    if any(
        ok in upper
        for ok in (
            "MIT",
            "APACHE",
            "BSD",
            "ISC",
            "UNLICENSE",
            "CC0",
            "0BSD",
            "PSF",
            "PYTHON-2.0",
            "PYTHON SOFTWARE FOUNDATION",
            "CC-BY-4.0",
            "CC-BY-3.0",
            "MPL-2.0",
            "ZLIB",
            "BLUEOAK",
        )
    ):
        return "SAFE"

    return "UNKNOWN"


def inspect_license_files(repo_dir: pathlib.Path) -> tuple[str | None, list[str]]:
    candidates = [
        p
        for p in repo_dir.iterdir()
        if p.is_file()
        and p.name.upper().startswith(("LICENSE", "LICENCE", "COPYING"))
    ]
    if not candidates:
        return None, []

    detected: list[str] = []
    for p in sorted(candidates, key=lambda x: x.name):
        try:
            text = _read_text_utf8(p)[:25000]
        except Exception:
            continue
        for label, pat in LICENSE_SIGNATURES:
            if pat.search(text) and label not in detected:
                detected.append(label)
    primary = detected[0] if detected else "UNRECOGNIZED_TEXT"
    return primary, detected


_FRONTMATTER_RE = re.compile(
    r"\A---\s*\r?\n(?=[A-Za-z0-9_-]+\s*:)(?:.*?\r?\n)*?---\s*(?:\r?\n|$)"
)
_FENCED_CODE_RE = re.compile(r"```[\s\S]*?```")
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_INLINE_HTML_TAG_RE = re.compile(r"<[^>]+>")
_HTML_ATTR_LINE_RE = re.compile(r'\b(?:src|href|alt|style|width|height|align)\s*=\s*["\']', re.I)
_DIVIDER_LINE_RE = re.compile(r"^[-*_=]{3,}\s*$")
_LEADING_DIVIDER_RE = re.compile(r"^(?:[-*_]{3,}\s+)+")
_GO_MAJOR_SUFFIX_RE = re.compile(r"/v\d+$")

_TEST_DIR_NAMES = {"tests", "test", "__tests__", "e2e", "cypress", "playwright"}
_EXACT_TEST_FILENAMES = {
    "test.py",
    "tests.py",
    "test.ts",
    "tests.ts",
    "test.js",
    "tests.js",
    "conftest.py",
}
_EXCLUDED_PART_DIRS = {
    ".git",
    ".github",
    ".venv",
    "venv",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "tests",
    "test",
    "__tests__",
    "__mocks__",
    "e2e",
    "cypress",
    "playwright",
    "fixtures",
    "testdata",
}
_EXCLUDED_PART_PREFIXES = (
    "test_",
    "index.",
    "__init__.",
    "conftest.",
    "setup.",
    "eslint.",
    "prettier.",
    "tsconfig.",
)
_EXCLUDED_PART_INFIXES = (
    ".test.",
    ".spec.",
    "_test.",
    "_spec.",
    ".stories.",
    ".config.",
    ".conf.",
    ".d.ts",
    ".min.",
)
_RC_FILE_RE = re.compile(r"^\.[a-z0-9_-]+rc\.(?:js|cjs|mjs|ts)$")


def _is_test_indicator_path(rel_posix: str) -> bool:
    lower_rel = rel_posix.lower().strip("/")
    if not lower_rel:
        return False
    parts = lower_rel.split("/")
    if any(seg in _TEST_DIR_NAMES for seg in parts[:-1]):
        return True
    fname = parts[-1]
    if fname in _EXACT_TEST_FILENAMES or fname.startswith("test_"):
        return True
    if any(tok in fname for tok in (".test.", ".spec.", "_test.", "_spec.")):
        return True
    return False


def _is_excluded_part_candidate(rel_posix: str) -> bool:
    lower_rel = rel_posix.lower().strip("/")
    if not lower_rel:
        return True
    parts = lower_rel.split("/")
    if any(seg in _EXCLUDED_PART_DIRS or seg.startswith(".") for seg in parts[:-1]):
        return True
    fname = parts[-1]
    if fname in _EXACT_TEST_FILENAMES or fname.startswith(_EXCLUDED_PART_PREFIXES):
        return True
    if any(tok in fname for tok in _EXCLUDED_PART_INFIXES):
        return True
    if _RC_FILE_RE.match(fname):
        return True
    return False


def _readme_sort_key(path: pathlib.Path) -> tuple[int, str]:
    lower = path.name.lower()
    if lower in ("readme.md", "readme.rst", "readme.txt", "readme"):
        return (0, lower)
    if lower in ("readme.en.md", "readme_en.md", "readme-en.md"):
        return (1, lower)
    if lower.startswith("readme"):
        return (2, lower)
    return (3, lower)


def _extract_clean_readme_excerpt(text: str) -> str:
    cleaned_doc = _FRONTMATTER_RE.sub("", text)
    cleaned_doc = _HTML_COMMENT_RE.sub(" ", cleaned_doc)
    cleaned_doc = _FENCED_CODE_RE.sub(" ", cleaned_doc)

    prose_lines: list[str] = []
    for raw_ln in cleaned_doc.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if ln.startswith(("#", "!", "[!", "<", ">", "|", "```")):
            continue
        if _DIVIDER_LINE_RE.match(ln):
            continue
        if _HTML_ATTR_LINE_RE.search(ln) and "<" not in ln and not ln.endswith("."):
            continue
        ln = _INLINE_HTML_TAG_RE.sub(" ", ln)
        ln = _LEADING_DIVIDER_RE.sub("", ln).strip()
        ln = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", ln)
        ln = re.sub(r"\s+", " ", ln).strip()
        if not ln or _DIVIDER_LINE_RE.match(ln) or _HTML_ATTR_LINE_RE.search(ln):
            continue
        if sum(1 for ch in ln if ch.isalpha()) < 12:
            continue
        prose_lines.append(ln)
        if len(prose_lines) >= 3:
            break
    return " ".join(prose_lines)[:320]


def inspect_readme_traps(repo_dir: pathlib.Path) -> tuple[list[str], str]:
    traps: list[str] = []
    summary_excerpt = ""
    candidates = [
        p
        for p in repo_dir.iterdir()
        if p.is_file() and p.name.upper().startswith(("README", "NOTICE"))
    ]
    for p in sorted(candidates, key=_readme_sort_key):
        upper = p.name.upper()
        try:
            text = _read_text_utf8(p)[:30000]
        except Exception:
            continue
        if upper.startswith("README") and not summary_excerpt:
            summary_excerpt = _extract_clean_readme_excerpt(text)
        for label, pat in README_RESTRICTION_PATTERNS:
            if pat.search(text) and label not in traps:
                traps.append(label)
    return traps, summary_excerpt


def _clean_pep508_name(spec: str) -> str | None:
    spec = spec.split("#", 1)[0].strip()
    if not spec or spec.startswith(("-", "git+", "http://", "https://")):
        return None
    m = re.match(r"^([A-Za-z0-9_.-]+)", spec)
    return m.group(1).lower().replace("_", "-") if m else None


def _parse_go_mod_dependencies(text: str) -> list[str]:
    modules: list[str] = []
    in_require_block = False
    for raw_line in text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if in_require_block:
            if line.startswith(")"):
                in_require_block = False
                continue
            closes_block = line.endswith(")")
            clean_line = line[:-1].strip() if closes_block else line
            tokens = clean_line.split()
            if tokens:
                mod = tokens[0].strip('"')
                if mod:
                    modules.append(mod)
            if closes_block:
                in_require_block = False
            continue
        if line.startswith("require") and (len(line) == 7 or line[7].isspace() or line[7] == "("):
            rest = line[7:].strip()
            if rest.startswith("("):
                in_require_block = True
                inner = rest[1:].strip()
                if inner and not inner.startswith(")"):
                    tokens = inner.split()
                    if tokens:
                        mod = tokens[0].strip('"')
                        if mod:
                            modules.append(mod)
                if rest.endswith(")"):
                    in_require_block = False
            else:
                tokens = rest.split()
                if tokens:
                    mod = tokens[0].strip('"')
                    if mod:
                        modules.append(mod)
    return modules


def extract_runtime_dependencies(repo_dir: pathlib.Path) -> tuple[list[tuple[str, str]], list[str]]:
    """Return list of (ecosystem, package_name) and any manifest-level license strings."""
    deps: list[tuple[str, str]] = []
    manifest_licenses: list[str] = []

    # 1. package.json (npm) — runtime dependencies only
    pkg_json = repo_dir / "package.json"
    if pkg_json.is_file():
        try:
            data = json.loads(_read_text_utf8(pkg_json))
            if isinstance(data.get("license"), str):
                manifest_licenses.append(f"package.json:{data['license']}")
            for pkg in (data.get("dependencies") or {}).keys():
                deps.append(("npm", str(pkg)))
        except Exception:
            pass

    # 2. requirements.txt (pypi)
    req_txt = repo_dir / "requirements.txt"
    if req_txt.is_file():
        try:
            for line in _read_text_utf8(req_txt).splitlines():
                name = _clean_pep508_name(line)
                if name:
                    deps.append(("pypi", name))
        except Exception:
            pass

    # 3. pyproject.toml (pypi)
    pyproject = repo_dir / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(_read_text_utf8(pyproject))
            proj = data.get("project") or {}
            lic = proj.get("license")
            if isinstance(lic, str):
                manifest_licenses.append(f"pyproject.toml:{lic}")
            elif isinstance(lic, dict) and lic.get("text"):
                manifest_licenses.append(f"pyproject.toml:{lic['text']}")
            for spec in proj.get("dependencies") or []:
                name = _clean_pep508_name(str(spec))
                if name:
                    deps.append(("pypi", name))
        except Exception:
            pass

    # 4. Cargo.toml (crates)
    cargo_toml = repo_dir / "Cargo.toml"
    if cargo_toml.is_file():
        try:
            data = tomllib.loads(_read_text_utf8(cargo_toml))
            pkg_sec = data.get("package") or {}
            if isinstance(pkg_sec.get("license"), str):
                manifest_licenses.append(f"Cargo.toml:{pkg_sec['license']}")
            for crate in (data.get("dependencies") or {}).keys():
                deps.append(("crates", str(crate)))
        except Exception:
            pass

    # 5. go.mod (gomod)
    go_mod = repo_dir / "go.mod"
    if go_mod.is_file():
        try:
            for mod in _parse_go_mod_dependencies(_read_text_utf8(go_mod)):
                deps.append(("gomod", mod))
        except Exception:
            pass

    # Deduplicate preserving order
    seen: set[tuple[str, str]] = set()
    unique_deps: list[tuple[str, str]] = []
    for item in deps:
        if item not in seen:
            seen.add(item)
            unique_deps.append(item)
    return unique_deps, manifest_licenses


def load_safe_replacements(
    path: pathlib.Path | None = None,
) -> dict[str, dict[str, Any]]:
    target = path or SAFE_REPLACEMENTS_JSON
    if not target.is_file():
        if path is None:
            try:
                from starter_replacements import STARTER_REPLACEMENTS

                return dict(STARTER_REPLACEMENTS)
            except ImportError:
                pass
        return {}
    try:
        payload = json.loads(_read_text_utf8(target))
        reps = payload.get("replacements")
        return reps if isinstance(reps, dict) else {}
    except (ValueError, OSError):
        return {}


def lookup_safe_replacements(
    eco: str, pkg: str, replacements_db: dict[str, dict[str, Any]] | None = None
) -> list[dict[str, str]]:
    db = replacements_db if replacements_db is not None else load_safe_replacements()
    if not db:
        return []
    raw_lower = pkg.lower().strip()
    norm_pkg = raw_lower.replace("_", "-")
    entry = db.get(norm_pkg) or db.get(raw_lower)
    if entry is None and eco == "gomod":
        stripped = _GO_MAJOR_SUFFIX_RE.sub("", raw_lower)
        entry = db.get(stripped)
    if not isinstance(entry, dict):
        return []
    ecosystems = entry.get("ecosystems")
    if isinstance(ecosystems, list) and ecosystems and eco and eco not in ecosystems:
        return []
    reps = entry.get("safe_replacements")
    return list(reps) if isinstance(reps, list) else []


def _walk_npm_v1_deps(
    deps_obj: dict[str, Any],
    out: list[tuple[str, str]],
    versions: dict[tuple[str, str], str] | None = None,
) -> None:
    for pkg_name, meta in deps_obj.items():
        if pkg_name:
            key = ("npm", str(pkg_name))
            out.append(key)
            if versions is not None and isinstance(meta, dict) and isinstance(meta.get("version"), str):
                ver = meta["version"].strip()
                if ver and key not in versions:
                    versions[key] = ver
        if isinstance(meta, dict) and isinstance(meta.get("dependencies"), dict):
            _walk_npm_v1_deps(meta["dependencies"], out, versions)


def _extract_lockfile_details(
    repo_dir: pathlib.Path,
) -> tuple[
    list[tuple[str, str]],
    dict[tuple[str, str], list[str]],
    list[str],
    dict[tuple[str, str], str],
]:
    lock_deps: list[tuple[str, str]] = []
    inline_licenses: dict[tuple[str, str], list[str]] = {}
    lockfile_versions: dict[tuple[str, str], str] = {}
    lockfiles_parsed: list[str] = []

    # 1. package-lock.json (npm)
    pkg_lock = repo_dir / "package-lock.json"
    if pkg_lock.is_file():
        try:
            data = json.loads(_read_text_utf8(pkg_lock))
            if isinstance(data, dict):
                lockfiles_parsed.append("package-lock.json")
                packages = data.get("packages")
                if isinstance(packages, dict):
                    for pkg_path, entry in packages.items():
                        if not pkg_path or "node_modules/" not in pkg_path:
                            continue
                        pkg_name = pkg_path.rsplit("node_modules/", 1)[-1].strip()
                        if not pkg_name:
                            continue
                        key = ("npm", pkg_name)
                        lock_deps.append(key)
                        if isinstance(entry, dict):
                            if isinstance(entry.get("version"), str) and entry["version"].strip():
                                lockfile_versions.setdefault(key, entry["version"].strip())
                            if isinstance(entry.get("license"), str):
                                lic_str = entry["license"].strip()
                                if lic_str:
                                    lics = inline_licenses.setdefault(key, [])
                                    if lic_str not in lics:
                                        lics.append(lic_str)
                elif isinstance(data.get("dependencies"), dict):
                    _walk_npm_v1_deps(data["dependencies"], lock_deps, lockfile_versions)
        except Exception:
            pass

    # 2. uv.lock (pypi)
    uv_lock = repo_dir / "uv.lock"
    if uv_lock.is_file():
        try:
            data = tomllib.loads(_read_text_utf8(uv_lock))
            if isinstance(data, dict):
                lockfiles_parsed.append("uv.lock")
                for pkg in data.get("package") or []:
                    if isinstance(pkg, dict) and pkg.get("name"):
                        name = str(pkg["name"]).strip().lower().replace("_", "-")
                        if name:
                            key = ("pypi", name)
                            lock_deps.append(key)
                            if pkg.get("version"):
                                lockfile_versions.setdefault(key, str(pkg["version"]).strip())
        except Exception:
            pass

    # 3. poetry.lock (pypi)
    poetry_lock = repo_dir / "poetry.lock"
    if poetry_lock.is_file():
        try:
            data = tomllib.loads(_read_text_utf8(poetry_lock))
            if isinstance(data, dict):
                lockfiles_parsed.append("poetry.lock")
                for pkg in data.get("package") or []:
                    if isinstance(pkg, dict) and pkg.get("name"):
                        name = str(pkg["name"]).strip().lower().replace("_", "-")
                        if name:
                            key = ("pypi", name)
                            lock_deps.append(key)
                            if pkg.get("version"):
                                lockfile_versions.setdefault(key, str(pkg["version"]).strip())
        except Exception:
            pass

    # 4. Cargo.lock (crates)
    cargo_lock = repo_dir / "Cargo.lock"
    if cargo_lock.is_file():
        try:
            data = tomllib.loads(_read_text_utf8(cargo_lock))
            if isinstance(data, dict):
                lockfiles_parsed.append("Cargo.lock")
                for pkg in data.get("package") or []:
                    if isinstance(pkg, dict) and pkg.get("name"):
                        name = str(pkg["name"]).strip()
                        if name:
                            key = ("crates", name)
                            lock_deps.append(key)
                            if pkg.get("version"):
                                lockfile_versions.setdefault(key, str(pkg["version"]).strip())
        except Exception:
            pass

    # 5. go.sum (gomod)
    go_sum = repo_dir / "go.sum"
    if go_sum.is_file():
        try:
            lines = _read_text_utf8(go_sum).splitlines()
            lockfiles_parsed.append("go.sum")
            for raw_line in lines:
                tokens = raw_line.strip().split()
                if tokens:
                    mod = tokens[0].strip()
                    if mod and "/" in mod:
                        key = ("gomod", mod)
                        lock_deps.append(key)
                        if len(tokens) >= 2:
                            ver = tokens[1].strip().removesuffix("/go.mod")
                            if ver:
                                lockfile_versions.setdefault(key, ver)
        except Exception:
            pass

    seen: set[tuple[str, str]] = set()
    unique_lock_deps: list[tuple[str, str]] = []
    for item in lock_deps:
        if item not in seen:
            seen.add(item)
            unique_lock_deps.append(item)
    return unique_lock_deps, inline_licenses, lockfiles_parsed, lockfile_versions


def extract_lockfile_dependencies(
    repo_dir: pathlib.Path,
) -> tuple[list[tuple[str, str]], dict[tuple[str, str], list[str]], list[str]]:
    """
    Parse transitive dependency graphs from root lockfiles using 100% Python stdlib.
    Returns (unique_lock_deps, inline_licenses_by_key, lockfiles_parsed).
    """
    unique_lock_deps, inline_licenses, lockfiles_parsed, _ = _extract_lockfile_details(repo_dir)
    return unique_lock_deps, inline_licenses, lockfiles_parsed


def _fetch_registry_license_uncached(ecosystem: str, pkg: str, timeout: float = 2.5) -> str | None:
    headers = {"User-Agent": "OSS-Intel-Agent-Verifier/1.0"}
    try:
        if ecosystem == "pypi":
            url = f"https://pypi.org/pypi/{urllib.parse.quote(pkg)}/json"
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                info = (json.loads(resp.read().decode("utf-8")) or {}).get("info") or {}
                classifiers = [
                    c.split("::")[-1].strip()
                    for c in (info.get("classifiers") or [])
                    if c.startswith("License ::")
                ]
                lic_expr = info.get("license_expression") or info.get("license") or ""
                if classifiers:
                    return " / ".join(classifiers)
                return str(lic_expr)[:120] if lic_expr else ""

        if ecosystem == "npm":
            encoded = urllib.parse.quote(pkg, safe="@/")
            url = f"https://registry.npmjs.org/{encoded}/latest"
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8")) or {}
                lic = data.get("license")
                if isinstance(lic, dict):
                    return str(lic.get("type") or "")
                return str(lic) if lic else ""

        if ecosystem == "crates":
            url = f"https://crates.io/api/v1/crates/{urllib.parse.quote(pkg)}"
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8")) or {}
                versions = data.get("versions") or []
                if versions:
                    return str(versions[0].get("license") or "")
                return ""
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None
    return None


def fetch_registry_license(
    ecosystem: str, pkg: str, timeout: float = 2.5, use_cache: bool = True
) -> str | None:
    if ecosystem not in _LIVE_REGISTRY_ECOSYSTEMS:
        return None
    cache_key = (ecosystem, pkg.lower().strip())
    if use_cache:
        with _REGISTRY_CACHE_LOCK:
            if cache_key in _REGISTRY_LICENSE_CACHE:
                return _REGISTRY_LICENSE_CACHE[cache_key]
    result = _fetch_registry_license_uncached(ecosystem, pkg, timeout=timeout)
    if use_cache and result is not None:
        with _REGISTRY_CACHE_LOCK:
            _REGISTRY_LICENSE_CACHE[cache_key] = result
    return result


def fingerprint_build_and_parts(repo_dir: pathlib.Path) -> dict[str, Any]:
    root_names = {p.name for p in repo_dir.iterdir()}
    has_docker = any(
        n in root_names
        for n in ("Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
    )
    has_lockfile = any(
        n in root_names
        for n in (
            "package-lock.json",
            "pnpm-lock.yaml",
            "yarn.lock",
            "uv.lock",
            "poetry.lock",
            "Cargo.lock",
            "go.sum",
        )
    )
    has_tests = any(n.lower() in _TEST_DIR_NAMES for n in root_names)

    # Find up to 5 clean, self-contained module candidates (25..350 lines, minimal relative imports)
    part_candidates: list[str] = []
    exts = {".py", ".ts", ".js", ".go", ".rs"}
    non_source_dirs = {".git", ".github", ".venv", "venv", "node_modules", "vendor", "dist", "build"}

    for root, dirs, files in os.walk(repo_dir):
        if not has_tests and any(d.lower() in _TEST_DIR_NAMES for d in dirs):
            has_tests = True
        dirs[:] = [d for d in sorted(dirs) if d not in non_source_dirs and not d.startswith(".")]
        for fname in sorted(files):
            p = pathlib.Path(root) / fname
            rel_posix = p.relative_to(repo_dir).as_posix()
            if not has_tests and _is_test_indicator_path(rel_posix):
                has_tests = True
            if p.suffix.lower() not in exts:
                continue
            if _is_excluded_part_candidate(rel_posix):
                continue
            if len(part_candidates) >= 5:
                continue
            try:
                if p.stat().st_size > 24000 or p.stat().st_size < 600:
                    continue
                content = _read_text_utf8(p)
            except Exception:
                continue
            lines = content.splitlines()
            if not (25 <= len(lines) <= 350):
                continue
            rel_imports = sum(
                1
                for ln in lines
                if re.match(r"^\s*(from\s+\.|import\s+.*\s+from\s+['\"]\.\.?/)", ln)
            )
            if rel_imports <= 1:
                part_candidates.append(rel_posix)
        if len(part_candidates) >= 5 and has_tests:
            break

    return {
        "has_docker": has_docker,
        "has_tests": has_tests,
        "has_lockfile": has_lockfile,
        "standalone_part_candidates": part_candidates,
    }


def scan_repository_static_intel(repo_dir: pathlib.Path) -> dict[str, Any]:
    """
    OPP-13 pure-stdlib static component intelligence:
    Dockerfile/docker-compose, Terraform lockfile/.tf, C/C++ manifests,
    vendored GPL/AGPL source headers, and agent instruction prompt-injection scan.
    """
    from agent_instruction_scanner import scan_agent_instruction_files
    from cpp_manifest_parsers import scan_cpp_manifests
    from infra_config_parsers import scan_infra_configs
    from vendored_header_walker import walk_vendored_copyleft_headers

    infra = scan_infra_configs(repo_dir)
    cpp = scan_cpp_manifests(repo_dir)
    vendored = walk_vendored_copyleft_headers(repo_dir)
    agent = scan_agent_instruction_files(repo_dir)

    restricted_license = {
        (str(r.get("ecosystem") or ""), str(r.get("package") or "").lower()): str(r.get("license") or "")
        for r in cpp.get("restricted_dependencies") or []
    }
    inventory: list[dict[str, str]] = []
    seen_inv: set[tuple[str, str, str]] = set()

    def _add_inv(eco: str, pkg: str, version: str, license_str: str) -> None:
        if not pkg:
            return
        key = (eco, pkg.lower(), version)
        if key in seen_inv:
            return
        seen_inv.add(key)
        inventory.append(
            {"ecosystem": eco, "package": pkg, "version": version, "license": license_str}
        )

    for img in infra.get("container_images") or []:
        _add_inv("container", str(img.get("package") or ""), str(img.get("version") or ""), "")
    for prov in infra.get("terraform_providers") or []:
        _add_inv(
            "terraform",
            str(prov.get("address") or prov.get("name") or ""),
            str(prov.get("version") or prov.get("constraints") or ""),
            str(prov.get("license") or ""),
        )
    for cdep in cpp.get("dependencies") or []:
        eco = str(cdep.get("ecosystem") or "native")
        pkg = str(cdep.get("package") or "")
        _add_inv(
            eco,
            pkg,
            str(cdep.get("version") or ""),
            restricted_license.get((eco, pkg.lower()), ""),
        )

    return {
        "infra_analysis": infra,
        "cpp_manifest_analysis": cpp,
        "vendored_headers": vendored,
        "agent_instruction_scan": agent,
        "component_intel_inventory": inventory,
    }


def _match_offline_restricted_package(eco: str, pkg: str) -> str | None:
    raw_lower = pkg.lower().strip()
    norm_pkg = raw_lower.replace("_", "-")
    if norm_pkg in KNOWN_RESTRICTED_PACKAGES:
        return KNOWN_RESTRICTED_PACKAGES[norm_pkg]
    if eco == "gomod":
        stripped = _GO_MAJOR_SUFFIX_RE.sub("", raw_lower)
        if stripped in KNOWN_RESTRICTED_PACKAGES:
            return KNOWN_RESTRICTED_PACKAGES[stripped]
    return None


def verify_directory(
    repo_dir: pathlib.Path,
    meta: dict[str, Any],
    check_registries: bool = True,
    max_registry_checks: int = 30,
    registry_workers: int = 6,
    is_local_audit: bool = False,
) -> dict[str, Any]:
    primary_lic, all_lics = inspect_license_files(repo_dir)
    readme_traps, readme_excerpt = inspect_readme_traps(repo_dir)
    deps, manifest_licenses = extract_runtime_dependencies(repo_dir)
    lock_deps, lock_inline_licenses, lockfiles_parsed, lockfile_versions = _extract_lockfile_details(repo_dir)
    fingerprint = fingerprint_build_and_parts(repo_dir)
    static_intel = scan_repository_static_intel(repo_dir)
    vendored_scan = static_intel["vendored_headers"]
    agent_scan = static_intel["agent_instruction_scan"]
    cpp_scan = static_intel["cpp_manifest_analysis"]
    infra_scan = static_intel["infra_analysis"]
    replacements_db = load_safe_replacements()

    blocked_deps: list[dict[str, Any]] = []
    caution_deps: list[dict[str, Any]] = []
    unresolved_deps: list[dict[str, str]] = []
    seen_blocked_keys: set[tuple[str, str]] = set()
    seen_caution_keys: set[tuple[str, str]] = set()
    seen_query_keys: set[tuple[str, str]] = set()
    to_query: list[tuple[str, str]] = []

    def _add_blocked(eco: str, pkg: str, lic: str, source: str) -> None:
        key = (eco, pkg.lower().strip())
        if key in seen_blocked_keys:
            return
        seen_blocked_keys.add(key)
        blocked_deps.append(
            {
                "ecosystem": eco,
                "package": pkg,
                "license": lic,
                "source": source,
                "safe_replacements": lookup_safe_replacements(eco, pkg, replacements_db),
            }
        )

    def _add_caution(eco: str, pkg: str, lic: str, source: str) -> None:
        key = (eco, pkg.lower().strip())
        if key in seen_caution_keys or key in seen_blocked_keys:
            return
        seen_caution_keys.add(key)
        caution_deps.append(
            {
                "ecosystem": eco,
                "package": pkg,
                "license": lic,
                "source": source,
                "safe_replacements": lookup_safe_replacements(eco, pkg, replacements_db),
            }
        )

    # Check manifest-declared package licenses too
    manifest_blocks = [
        ml for ml in manifest_licenses if classify_license_expression(ml.split(":", 1)[1]) == "BLOCKED"
    ]

    # Normalize lockfile maps by lowercased (eco, pkg) so manifest/lockfile case diffs never drop versions/licenses
    norm_inline_licenses: dict[tuple[str, str], list[str]] = {}
    for (leco, lpkg), lics in lock_inline_licenses.items():
        nkey = (leco, lpkg.lower().strip())
        bucket = norm_inline_licenses.setdefault(nkey, [])
        for lic in lics:
            if lic not in bucket:
                bucket.append(lic)

    norm_lock_versions: dict[tuple[str, str], str] = {}
    for (leco, lpkg), lver in lockfile_versions.items():
        nkey = (leco, lpkg.lower().strip())
        if lver and nkey not in norm_lock_versions:
            norm_lock_versions[nkey] = lver

    # OPP-13: C/C++ native manifest restricted packages (vcpkg / Conan / CMake)
    for restricted in cpp_scan.get("restricted_dependencies") or []:
        r_eco = str(restricted.get("ecosystem") or "native")
        r_pkg = str(restricted.get("package") or "")
        r_lic = str(restricted.get("license") or "")
        r_src = str(restricted.get("source") or "cpp_manifest")
        if not r_pkg or not r_lic:
            continue
        if "LGPL" in r_lic.upper():
            _add_caution(r_eco, r_pkg, r_lic, r_src)
        else:
            _add_blocked(r_eco, r_pkg, r_lic, r_src)

    for eco, pkg in deps:
        restricted_lic = _match_offline_restricted_package(eco, pkg)
        if restricted_lic:
            _add_blocked(eco, pkg, restricted_lic, "offline_known_denylist")
            continue

        qkey = (eco, pkg.lower().strip())
        # Skip redundant live registry lookup if package-lock.json already provides an inline license
        if norm_inline_licenses.get(qkey):
            continue

        if (
            check_registries
            and eco in _LIVE_REGISTRY_ECOSYSTEMS
            and len(to_query) < max_registry_checks
        ):
            if qkey not in seen_query_keys:
                seen_query_keys.add(qkey)
                to_query.append((eco, pkg))

    # Transitive lockfile check (100% offline denylist + inline lockfile license metadata + optional live registry)
    for eco, pkg in lock_deps:
        restricted_lic = _match_offline_restricted_package(eco, pkg)
        if restricted_lic:
            _add_blocked(eco, pkg, restricted_lic, "lockfile_offline_denylist")
            continue
        qkey = (eco, pkg.lower().strip())
        inline_lics = norm_inline_licenses.get(qkey) or []
        if inline_lics:
            for inline_lic in inline_lics:
                verdict = classify_license_expression(inline_lic)
                if verdict == "BLOCKED":
                    _add_blocked(eco, pkg, inline_lic, "package-lock.json")
                elif verdict == "CAUTION_LGPL":
                    _add_caution(eco, pkg, inline_lic, "package-lock.json")
                elif verdict == "UNKNOWN":
                    unresolved_deps.append(
                        {"ecosystem": eco, "package": pkg, "reason": f"lockfile_unrecognized_license:{inline_lic[:60]}"}
                    )
            continue

        if (
            check_registries
            and eco in _LIVE_REGISTRY_ECOSYSTEMS
            and len(to_query) < max_registry_checks
        ):
            if qkey not in seen_query_keys and qkey not in seen_blocked_keys:
                seen_query_keys.add(qkey)
                to_query.append((eco, pkg))

    # Bounded parallel registry prefetch (populates thread-safe in-memory cache)
    reg_results: dict[tuple[str, str], str | None] = {}
    if to_query:
        workers = max(1, min(registry_workers, len(to_query)))
        if workers == 1:
            reg_results = {item: fetch_registry_license(item[0], item[1]) for item in to_query}
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                future_map = {
                    pool.submit(fetch_registry_license, eco, pkg): (eco, pkg)
                    for eco, pkg in to_query
                }
                reg_results = {}
                for fut, key in future_map.items():
                    try:
                        reg_results[key] = fut.result()
                    except Exception:
                        reg_results[key] = None

        # Evaluate in deterministic manifest + lockfile order
        for eco, pkg in to_query:
            reg_lic = reg_results.get((eco, pkg))
            if reg_lic is None:
                unresolved_deps.append(
                    {"ecosystem": eco, "package": pkg, "reason": "registry_fetch_failed_or_timeout"}
                )
            elif not reg_lic:
                unresolved_deps.append(
                    {"ecosystem": eco, "package": pkg, "reason": "registry_license_empty"}
                )
            else:
                verdict = classify_license_expression(reg_lic)
                if verdict == "BLOCKED":
                    _add_blocked(eco, pkg, reg_lic, f"{eco}_registry")
                elif verdict == "CAUTION_LGPL":
                    _add_caution(eco, pkg, reg_lic, f"{eco}_registry")
                elif verdict == "UNKNOWN":
                    unresolved_deps.append(
                        {"ecosystem": eco, "package": pkg, "reason": f"unrecognized_license:{reg_lic[:60]}"}
                    )

    checked_deps_count = sum(1 for item in to_query if reg_results.get(item) is not None)

    # Build consolidated dependency inventory (for CycloneDX 1.5, SPDX 2.3 & THIRD_PARTY_NOTICES)
    norm_reg_results = {(eco, pkg.lower().strip()): val for (eco, pkg), val in reg_results.items()}
    resolved_lic_by_key: dict[tuple[str, str], str] = {}
    for eco, pkg in [*deps, *lock_deps]:
        lkey = (eco, pkg.lower().strip())
        restricted = _match_offline_restricted_package(eco, pkg)
        if restricted:
            resolved_lic_by_key[lkey] = restricted
            continue
        inlines = norm_inline_licenses.get(lkey) or []
        if inlines:
            resolved_lic_by_key[lkey] = " / ".join(inlines)
            continue
        reg_val = norm_reg_results.get(lkey)
        if reg_val:
            resolved_lic_by_key[lkey] = reg_val

    dep_inventory: list[dict[str, str]] = []
    seen_inv: set[tuple[str, str]] = set()
    for eco, pkg in [*deps, *lock_deps]:
        lkey = (eco, pkg.lower().strip())
        if lkey in seen_inv:
            continue
        seen_inv.add(lkey)
        ver = norm_lock_versions.get(lkey, "")
        dep_inventory.append(
            {
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "license": resolved_lic_by_key.get(lkey, ""),
            }
        )

    # Compute final legal verdict
    reasons: list[str] = []
    if any(lic in BLOCKED_FILE_LICENSES for lic in all_lics) or manifest_blocks:
        legal_status = "BLOCKED_LICENSE_MISMATCH"
        reasons.append(f"Restrictive license detected in repo files: {all_lics or manifest_blocks}")
    elif readme_traps:
        legal_status = "BLOCKED_README_RESTRICTION"
        reasons.append(f"README/NOTICE commercial trap flags: {', '.join(readme_traps)}")
    elif vendored_scan.get("blocked_headers"):
        legal_status = "BLOCKED_VENDORED_COPYLEFT_HEADER"
        sample_headers = ", ".join(
            f"{h['path']} ({h['license']})" for h in vendored_scan["blocked_headers"][:5]
        )
        reasons.append(
            f"Vendored/source GPL/AGPL license header(s) detected ({len(vendored_scan['blocked_headers'])}): {sample_headers}"
        )
    elif agent_scan.get("verdict") == "BLOCKED_MALICIOUS_AGENT_INSTRUCTIONS":
        legal_status = "BLOCKED_MALICIOUS_AGENT_INSTRUCTIONS"
        agent_rules = ", ".join(sorted(agent_scan.get("rule_counts") or {}))
        reasons.append(
            f"Malicious AI-agent instruction file scan ({len(agent_scan.get('findings') or [])} findings): {agent_rules}"
        )
    elif blocked_deps:
        legal_status = "BLOCKED_TRANSITIVE_COPYLEFT"
        formatted = ", ".join(f"{d['package']} ({d['license']})" for d in blocked_deps)
        reasons.append(f"Copyleft/restricted runtime dependencies: {formatted}")
    elif (
        (primary_lic is None and not is_local_audit)
        or primary_lic == "UNRECOGNIZED_TEXT"
        or caution_deps
        or vendored_scan.get("caution_headers")
        or agent_scan.get("verdict") == "CAUTION_AGENT_INSTRUCTIONS_REVIEW"
    ):
        legal_status = "CAUTION_REVIEW_REQUIRED"
        if primary_lic is None and not is_local_audit:
            reasons.append("No root LICENSE file found despite GitHub metadata tag.")
        elif primary_lic == "UNRECOGNIZED_TEXT":
            reasons.append("Root LICENSE text did not match standard SPDX template.")
        if caution_deps:
            formatted = ", ".join(f"{d['package']} ({d['license']})" for d in caution_deps)
            reasons.append(f"LGPL dynamic-linking dependencies present: {formatted}")
        if vendored_scan.get("caution_headers"):
            sample_lgpl = ", ".join(
                f"{h['path']} ({h['license']})" for h in vendored_scan["caution_headers"][:5]
            )
            reasons.append(f"LGPL source headers require dynamic-linking review: {sample_lgpl}")
        if agent_scan.get("verdict") == "CAUTION_AGENT_INSTRUCTIONS_REVIEW":
            agent_rules = ", ".join(sorted(agent_scan.get("rule_counts") or {}))
            reasons.append(f"AI-agent instruction files need manual review: {agent_rules}")
    else:
        legal_status = "PASS_COMMERCIAL_SAFE"
        lic_prefix = (
            f"Verified {primary_lic} LICENSE file, clean README"
            if primary_lic
            else "Local proprietary/private repo (no root OSS LICENSE required)"
        )
        lock_note = (
            f"; {len(lock_deps)} transitive lockfile deps scanned across {', '.join(lockfiles_parsed)}"
            if lock_deps
            else ""
        )
        if len(deps) == 0 and len(lock_deps) == 0:
            reasons.append(
                f"{lic_prefix}, and 0 declared runtime dependencies."
            )
        elif lock_deps:
            total_unique = len({(e, p.lower().strip()) for e, p in [*deps, *lock_deps]})
            reasons.append(
                f"{lic_prefix}, and 0 copyleft packages detected "
                f"({checked_deps_count}/{total_unique} unique runtime deps registry-checked; "
                f"all {total_unique} checked against offline copyleft denylist{lock_note})."
            )
        else:
            reasons.append(
                f"{lic_prefix}, and 0 copyleft packages detected "
                f"({checked_deps_count}/{len(deps)} declared runtime deps registry-checked; "
                f"all {len(deps)} checked against offline copyleft denylist)."
            )

    return {
        "full_name": meta.get("full_name", repo_dir.name),
        "html_url": meta.get("html_url", ""),
        "commit_sha": meta.get("commit_sha", ""),
        "declared_github_license": meta.get("license", ""),
        "verified_file_license": primary_lic,
        "all_detected_file_licenses": all_lics,
        "manifest_licenses": manifest_licenses,
        "readme_traps": readme_traps,
        "readme_excerpt": readme_excerpt or meta.get("description", ""),
        "runtime_dep_count": len(deps),
        "transitive_dep_count": len(lock_deps),
        "lockfiles_parsed": lockfiles_parsed,
        "registry_deps_checked": checked_deps_count,
        "blocked_dependencies": blocked_deps,
        "caution_dependencies": caution_deps,
        "unresolved_dependencies": unresolved_deps,
        "dependency_inventory": dep_inventory if is_local_audit else [],
        "legal_status": legal_status,
        "legal_reasons": reasons,
        "stars": int(meta.get("stars") or 0),
        "forks": int(meta.get("forks") or 0),
        "star_gain_observed": int(meta.get("star_gain_observed") or 0),
        "recent_stars_per_day": float(meta.get("recent_stars_per_day") or 0.0),
        "score_total": int(meta.get("score_total") or 0),
        "language": meta.get("language", ""),
        "source_profile": meta.get("source_profile", ""),
        # OPP-13 static component intelligence (additive, 100% offline)
        "dockerfile_analysis": infra_scan.get("dockerfiles") or [],
        "docker_compose_analysis": infra_scan.get("compose_files") or [],
        "terraform_analysis": infra_scan.get("terraform") or {},
        "cpp_analysis": cpp_scan,
        "infra_findings": infra_scan.get("findings") or [],
        "component_intel_inventory": static_intel.get("component_intel_inventory") or [],
        "vendored_copyleft_headers": {
            "files_scanned": vendored_scan.get("files_scanned", 0),
            "truncated": vendored_scan.get("truncated", False),
            "copyleft_file_count": vendored_scan.get("copyleft_file_count", 0),
            "blocked_headers": vendored_scan.get("blocked_headers") or [],
            "caution_headers": vendored_scan.get("caution_headers") or [],
            "dual_licensed_headers": vendored_scan.get("dual_licensed_headers") or [],
            "highest_severity": vendored_scan.get("highest_severity", "none"),
        },
        "agent_instruction_scan": agent_scan,
        **fingerprint,
    }


def _github_api_headers() -> dict[str, str]:
    headers = {
        "User-Agent": "OSS-Intel-Agent-Verifier/1.0",
        "Accept": "application/vnd.github+json",
    }
    # Never print, log, or persist GITHUB_TOKEN; use strictly in request header if present
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token.strip()}"
    return headers


def _select_files_from_tree_entries(
    tree_entries: list[dict[str, Any]],
) -> tuple[list[str], bool, bool]:
    """Select only root license/readme/manifests and up to 8 small source candidates."""
    to_fetch: list[str] = []
    source_candidates: list[str] = []
    has_tests_tree = False
    has_lockfile_tree = False

    root_manifests = {
        "package.json",
        "requirements.txt",
        "pyproject.toml",
        "cargo.toml",
        "go.mod",
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        # OPP-13 static component-intelligence root manifests
        "agents.md",
        "claude.md",
        "gemini.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".terraform.lock.hcl",
        "vcpkg.json",
        "conanfile.txt",
        "cmakelists.txt",
    }
    lockfiles = {
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "uv.lock",
        "poetry.lock",
        "cargo.lock",
        "go.sum",
    }
    code_exts = (".py", ".ts", ".js", ".go", ".rs")

    for entry in tree_entries:
        if entry.get("type") != "blob":
            continue
        rel_path = str(entry.get("path") or "")
        size = int(entry.get("size") or 0)
        if not rel_path:
            continue

        lower_path = rel_path.lower()
        if not has_tests_tree and _is_test_indicator_path(rel_path):
            has_tests_tree = True

        if "/" not in rel_path:
            if lower_path in lockfiles:
                has_lockfile_tree = True
                continue
            if (
                lower_path.startswith(("license", "licence", "copying", "readme", "notice"))
                or lower_path in root_manifests
                or (lower_path.endswith(".tf") and not lower_path.endswith(".tfvars"))
            ) and size <= 150_000:
                to_fetch.append(rel_path)
                continue
        elif size <= 150_000 and (
            lower_path == ".github/copilot-instructions.md"
            or (
                lower_path.startswith(".cursor/rules/")
                and lower_path.endswith((".mdc", ".md", ".txt"))
            )
        ):
            to_fetch.append(rel_path)
            continue

        if (
            600 <= size <= 24_000
            and lower_path.endswith(code_exts)
            and not _is_excluded_part_candidate(rel_path)
            and len(source_candidates) < 8
        ):
            source_candidates.append(rel_path)

    return to_fetch + source_candidates, has_tests_tree, has_lockfile_tree


def _download_raw_file(full_name: str, ref: str, rel_path: str, dest_root: pathlib.Path, timeout: float = 6.0) -> bool:
    quoted_path = "/".join(urllib.parse.quote(seg) for seg in rel_path.split("/"))
    raw_url = f"https://raw.githubusercontent.com/{full_name}/{urllib.parse.quote(ref)}/{quoted_path}"
    req = urllib.request.Request(raw_url, headers={"User-Agent": "OSS-Intel-Agent-Verifier/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            content = resp.read(200_000)
        out_path = dest_root / rel_path
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(content)
        return True
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def clone_and_verify(
    row: dict[str, Any], check_registries: bool = True, http_timeout: float = 8.0
) -> dict[str, Any]:
    """Fetch repo tree + manifest/license/candidate files via HTTPS (no git.exe subprocesses)."""
    full_name = str(row.get("full_name") or "").strip()
    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="oss_intel_verify_"))
    repo_dir = tmp_root / "repo"
    repo_dir.mkdir(parents=True, exist_ok=True)

    try:
        tree_url = f"https://api.github.com/repos/{full_name}/git/trees/HEAD?recursive=1"
        req = urllib.request.Request(tree_url, headers=_github_api_headers())
        commit_sha = ""
        selected_files: list[str] = []
        has_tests_tree = False
        has_lockfile_tree = False

        try:
            with urllib.request.urlopen(req, timeout=http_timeout) as resp:
                tree_data = json.loads(resp.read().decode("utf-8")) or {}
            commit_sha = str(tree_data.get("sha") or "")[:12]
            selected_files, has_tests_tree, has_lockfile_tree = _select_files_from_tree_entries(
                tree_data.get("tree") or []
            )
        except urllib.error.HTTPError as exc:
            if exc.code in (404, 451):
                return {
                    "full_name": full_name,
                    "html_url": row.get("html_url", ""),
                    "commit_sha": "",
                    "declared_github_license": row.get("license", ""),
                    "verified_file_license": None,
                    "legal_status": "CAUTION_REPO_UNAVAILABLE",
                    "legal_reasons": [f"Repository unavailable on GitHub (HTTP {exc.code})."],
                    "stars": int(row.get("stars") or 0),
                    "forks": int(row.get("forks") or 0),
                    "star_gain_observed": int(row.get("star_gain_observed") or 0),
                    "recent_stars_per_day": float(row.get("recent_stars_per_day") or 0.0),
                    "score_total": int(row.get("score_total") or 0),
                    "language": row.get("language", ""),
                    "source_profile": row.get("source_profile", ""),
                    "readme_excerpt": row.get("description", ""),
                    "runtime_dep_count": 0,
                    "registry_deps_checked": 0,
                    "blocked_dependencies": [],
                    "caution_dependencies": [],
                    "has_docker": False,
                    "has_tests": False,
                    "has_lockfile": False,
                    "standalone_part_candidates": [],
                }
            # Fallback if unauthenticated GitHub REST rate limit hit: probe common root filenames directly via raw CDN
            commit_sha = "HEAD"
            selected_files = [
                "LICENSE",
                "LICENSE.md",
                "LICENSE.txt",
                "README.md",
                "NOTICE",
                "package.json",
                "requirements.txt",
                "pyproject.toml",
                "Cargo.toml",
                "go.mod",
                "Dockerfile",
                "docker-compose.yml",
                ".terraform.lock.hcl",
                "AGENTS.md",
                ".cursorrules",
                "CLAUDE.md",
                "vcpkg.json",
                "conanfile.txt",
                "CMakeLists.txt",
            ]
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            return {
                "full_name": full_name,
                "html_url": row.get("html_url", ""),
                "commit_sha": "",
                "declared_github_license": row.get("license", ""),
                "verified_file_license": None,
                "legal_status": "CAUTION_NETWORK_TIMEOUT",
                "legal_reasons": [f"Network timeout fetching repository metadata: {exc}"],
                "stars": int(row.get("stars") or 0),
                "forks": int(row.get("forks") or 0),
                "star_gain_observed": int(row.get("star_gain_observed") or 0),
                "recent_stars_per_day": float(row.get("recent_stars_per_day") or 0.0),
                "score_total": int(row.get("score_total") or 0),
                "language": row.get("language", ""),
                "source_profile": row.get("source_profile", ""),
                "readme_excerpt": row.get("description", ""),
                "runtime_dep_count": 0,
                "blocked_dependencies": [],
                "caution_dependencies": [],
                "has_docker": False,
                "has_tests": False,
                "has_lockfile": False,
                "standalone_part_candidates": [],
            }

        ref = commit_sha or "HEAD"
        if selected_files:
            dl_workers = max(1, min(6, len(selected_files)))
            with concurrent.futures.ThreadPoolExecutor(max_workers=dl_workers) as pool:
                list(
                    pool.map(
                        lambda rel_p: _download_raw_file(full_name, ref, rel_p, repo_dir),
                        selected_files,
                    )
                )

        row_with_sha = {**row, "commit_sha": "" if commit_sha == "HEAD" else commit_sha}
        result = verify_directory(
            repo_dir, row_with_sha, check_registries=check_registries, max_registry_checks=30
        )
        result["has_tests"] = bool(result.get("has_tests") or has_tests_tree)
        result["has_lockfile"] = bool(result.get("has_lockfile") or has_lockfile_tree)
        return result
    finally:
        shutil.rmtree(tmp_root, onerror=_on_rm_error)


def render_compliance_report(result: dict[str, Any]) -> str:
    """Render a client-ready local compliance audit report with curated MIT/Apache replacements."""
    now_str = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    lockfiles = ", ".join(result.get("lockfiles_parsed") or []) or "None found"
    blocked = result.get("blocked_dependencies") or []
    caution = result.get("caution_dependencies") or []
    unresolved = result.get("unresolved_dependencies") or []

    lines = [
        f"# ShipSafe OSS — Local Compliance & License-Trap Audit Report",
        "",
        f"- **Target:** `{result.get('full_name', 'local-target')}`",
        f"- **Generated (UTC):** `{now_str}` (100% local scan — zero source code uploaded)",
        f"- **Legal Verdict:** `{result.get('legal_status', 'UNKNOWN')}`",
        f"- **Root License File:** `{result.get('verified_file_license') or 'Not present / single-file scan'}`",
        f"- **Manifests & Lockfiles Scanned:** Declared deps: `{result.get('runtime_dep_count', 0)}` | Transitive lockfile deps: `{result.get('transitive_dep_count', 0)}` (`{lockfiles}`) | Live registry checked: `{result.get('registry_deps_checked', 0)}` | Unresolved: `{len(unresolved)}`",
        "",
        "## Summary Findings",
    ]
    for r in result.get("legal_reasons") or []:
        lines.append(f"- {r}")

    lines.extend(["", "## Action Required — Blocked Copyleft / Proprietary Traps"])
    if blocked:
        lines.extend(
            [
                "| Package | Ecosystem | Detected License | Source | Recommended Permissive Replacements |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for d in blocked:
            reps = d.get("safe_replacements") or []
            rep_str = (
                "; ".join(f"`{r['name']}` ({r['license']}) — {r['migration_note']}" for r in reps)
                if reps
                else "No curated replacement in DB yet — review manually"
            )
            lines.append(
                f"| `{d['package']}` | `{d['ecosystem']}` | `{d['license']}` | `{d['source']}` | {rep_str} |"
            )
    else:
        lines.append("_0 blocked copyleft or proprietary dependencies detected._")

    lines.extend(["", "## Caution — LGPL / Manual Review Items"])
    if caution:
        lines.extend(
            [
                "| Package | Ecosystem | Detected License | Source | Permissive Alternatives |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for d in caution:
            reps = d.get("safe_replacements") or []
            rep_str = (
                "; ".join(f"`{r['name']}` ({r['license']})" for r in reps)
                if reps
                else "Ensure dynamic linking / LGPL compliance"
            )
            lines.append(
                f"| `{d['package']}` | `{d['ecosystem']}` | `{d['license']}` | `{d['source']}` | {rep_str} |"
            )
    else:
        lines.append("_0 LGPL or caution dependencies detected._")

    lines.extend(["", "## Unresolved / Unverified Packages (Manual Spot-Check)"])
    if unresolved:
        lines.extend(
            [
                "| Package | Ecosystem | Reason |",
                "| :--- | :--- | :--- |",
            ]
        )
        for u in unresolved[:50]:
            lines.append(f"| `{u['package']}` | `{u['ecosystem']}` | `{u['reason']}` |")
        if len(unresolved) > 50:
            lines.append(f"\n_...and {len(unresolved) - 50} additional unresolved entries._")
    else:
        lines.append("_0 unresolved registry lookups in this scan._")

    lines.extend(
        [
            "",
            "## Sprint 4 — Container, IaC, Native Dependency & Agent-Instruction Static Intel",
            f"- **Dockerfiles analyzed:** `{len(result.get('dockerfile_analysis') or [])}` | "
            f"**Compose files analyzed:** `{len(result.get('docker_compose_analysis') or [])}` | "
            f"**Infra findings:** `{len(result.get('infra_findings') or [])}`",
        ]
    )
    for f in (result.get("infra_findings") or [])[:20]:
        lines.append(
            f"- `[{f.get('severity', 'low').upper()}]` `{f.get('rule_id')}` at `{f.get('file')}:{f.get('line', 0)}` — {f.get('message')}"
        )
    if len(result.get("infra_findings") or []) > 20:
        lines.append(f"- _...and {len(result.get('infra_findings') or []) - 20} additional infra findings._")

    tf = result.get("terraform_analysis") or {}
    cpp = result.get("cpp_analysis") or {}
    vh = result.get("vendored_copyleft_headers") or {}
    agent = result.get("agent_instruction_scan") or {}
    lines.extend(
        [
            "",
            "### Terraform / IaC Lockfile & Module Pinning",
            f"- **Providers (locked + declared):** `{len(tf.get('providers') or [])}` | "
            f"**Lockfile parsed:** `{(tf.get('lockfile') or {}).get('file') or 'None'}` | "
            f"**Modules:** `{len(tf.get('modules') or [])}` | **TF files scanned:** `{', '.join(tf.get('tf_files_scanned') or []) or 'None'}`",
            "",
            "### C/C++ Native Dependency Manifests (vcpkg / Conan / CMake)",
            f"- **Manifests scanned:** `{', '.join(cpp.get('files_scanned') or []) or 'None'}` | "
            f"**Native deps parsed:** `{cpp.get('cpp_dep_count', 0)}` | "
            f"**Known restricted packages:** `{len(cpp.get('restricted_dependencies') or [])}`",
            "",
            "### Vendored GPL/AGPL Source-Header Walker & Agent-Instruction Injection Scan",
            f"- **Source files header-scanned:** `{vh.get('files_scanned', 0)}` | "
            f"**Copyleft headers:** `{vh.get('copyleft_file_count', 0)}` "
            f"(blocked: `{len(vh.get('blocked_headers') or [])}`, LGPL caution: `{len(vh.get('caution_headers') or [])}`, "
            f"dual-licensed permissive option: `{len(vh.get('dual_licensed_headers') or [])}`)",
            f"- **Agent instruction files scanned:** `{', '.join(agent.get('files_scanned') or []) or 'None'}` | "
            f"**Verdict:** `{agent.get('verdict', 'SAFE_AGENT_INSTRUCTIONS')}` | "
            f"**Findings:** `{len(agent.get('findings') or [])}` (highest severity: `{agent.get('highest_severity', 'none')}`)",
        ]
    )
    for finding in (agent.get("findings") or [])[:20]:
        lines.append(
            f"- `[{str(finding.get('severity', 'low')).upper()}]` `{finding.get('rule_id')}` at `{finding.get('file')}:{finding.get('line', 0)}` — {finding.get('message')}"
        )
    if len(agent.get("findings") or []) > 20:
        lines.append(f"- _...and {len(agent.get('findings') or []) - 20} additional agent-instruction findings._")

    lines.extend(
        [
            "",
            "## Commercial Attribution Checklist (`THIRD_PARTY_LICENSES`)",
            "1. Retain original copyright notices and license texts for all permissive (`MIT`, `Apache-2.0`, `BSD-*`, `ISC`) dependencies.",
            "2. Include `NOTICE` files for any `Apache-2.0` packages distributed to clients.",
            "",
            "---",
            f"> **{FULL_DISCLAIMER}**",
            "",
        ]
    )
    return "\n".join(lines)


def audit_local_target(
    target_path: pathlib.Path,
    check_registries: bool = True,
    emit_report: pathlib.Path | None = None,
    max_registry_checks: int = 150,
    emit_cyclonedx: pathlib.Path | None = None,
    emit_spdx: pathlib.Path | None = None,
    emit_notices: pathlib.Path | None = None,
    github_step_summary: bool = False,
    emit_exec_summary: pathlib.Path | None = None,
    brand_name: str = "",
    policy: str = "default",
    check_slopsquatting: bool = False,
    cyclonedx_version: str = "1.5",
    spdx_version: str = "2.3",
) -> dict[str, Any]:
    """Audit a local repository directory OR a single lockfile/manifest file with zero cloud upload."""
    from sbom_and_notices import (
        detect_ai_models_in_directory,
        generate_cyclonedx_sbom,
        generate_spdx_sbom,
        generate_third_party_notices,
        query_osv_vulnerabilities,
        render_executive_summary_html,
        render_executive_summary_markdown,
        render_github_pr_summary,
    )

    resolved = target_path.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Local target not found: {resolved}")

    if resolved.is_dir():
        scan_dir = resolved
        result = verify_directory(
            resolved,
            {"full_name": resolved.name, "html_url": str(resolved)},
            check_registries=check_registries,
            max_registry_checks=max_registry_checks,
            is_local_audit=True,
        )
        osv_res = query_osv_vulnerabilities(
            result.get("dependency_inventory") or [], check_registries=check_registries
        )
        result.update(osv_res)
        result["policy_preset"] = policy
        result["ai_models_detected"] = detect_ai_models_in_directory(scan_dir)
        if check_slopsquatting:
            from slopsquatting_firewall import check_package_slopsquatting, load_vetted_package_names

            alerts = []
            vetted_cache: dict[str, set[str]] = {}
            for item in (result.get("dependency_inventory") or [])[:50]:
                eco = str(item.get("ecosystem") or "").lower()
                pkg = str(item.get("package") or "")
                if eco not in ("npm", "pypi", "crates") or not pkg:
                    continue
                if eco not in vetted_cache:
                    vetted_cache[eco] = load_vetted_package_names(eco)
                chk = check_package_slopsquatting(
                    eco, pkg, check_registries=check_registries, vetted_names=vetted_cache[eco]
                )
                if chk["verdict"] != "SAFE":
                    alerts.append(chk)
            result["slopsquatting_alerts"] = alerts
        notices_text = generate_third_party_notices(scan_dir, result) if emit_notices is not None else None
    else:
        tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="oss_local_file_audit_"))
        try:
            shutil.copyfile(resolved, tmp_root / resolved.name)
            result = verify_directory(
                tmp_root,
                {"full_name": resolved.name, "html_url": str(resolved)},
                check_registries=check_registries,
                max_registry_checks=max_registry_checks,
                is_local_audit=True,
            )
            osv_res = query_osv_vulnerabilities(
                result.get("dependency_inventory") or [], check_registries=check_registries
            )
            result.update(osv_res)
            result["policy_preset"] = policy
            notices_text = generate_third_party_notices(tmp_root, result) if emit_notices is not None else None
        finally:
            shutil.rmtree(tmp_root, onerror=_on_rm_error)

    if emit_report is not None:
        emit_report.parent.mkdir(parents=True, exist_ok=True)
        emit_report.write_text(render_compliance_report(result), encoding="utf-8")

    if emit_cyclonedx is not None:
        emit_cyclonedx.parent.mkdir(parents=True, exist_ok=True)
        emit_cyclonedx.write_text(
            json.dumps(generate_cyclonedx_sbom(result, spec_version=cyclonedx_version), indent=2),
            encoding="utf-8",
        )

    if emit_spdx is not None:
        emit_spdx.parent.mkdir(parents=True, exist_ok=True)
        emit_spdx.write_text(
            json.dumps(generate_spdx_sbom(result, spec_version=spdx_version), indent=2),
            encoding="utf-8",
        )

    if emit_notices is not None and notices_text is not None:
        emit_notices.parent.mkdir(parents=True, exist_ok=True)
        emit_notices.write_text(notices_text, encoding="utf-8")

    if emit_exec_summary is not None:
        emit_exec_summary.parent.mkdir(parents=True, exist_ok=True)
        if emit_exec_summary.suffix.lower() in (".html", ".htm"):
            html_out = emit_exec_summary
            md_out = emit_exec_summary.with_suffix(".md")
        else:
            md_out = emit_exec_summary
            html_out = emit_exec_summary.with_suffix(".html")
        md_out.write_text(render_executive_summary_markdown(result, brand_name=brand_name), encoding="utf-8")
        html_out.write_text(render_executive_summary_html(result, brand_name=brand_name), encoding="utf-8")

    if github_step_summary:
        summary_env = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_env:
            summary_path = pathlib.Path(summary_env)
            summary_path.parent.mkdir(parents=True, exist_ok=True)
            with summary_path.open("a", encoding="utf-8") as f:
                f.write(render_github_pr_summary(result) + "\n")

    return result


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deep-verify commercial-safe OSS candidates or audit a local repo/lockfile.",
        epilog=(
            "Examples:\n"
            "  shipsafe --local . --policy eu-cra-2027 --emit-cyclonedx shipsafe-sbom.cdx.json --fail-on-blocked\n"
            "  shipsafe --local ./repo --emit-report COMPLIANCE_AUDIT_REPORT.md --emit-notices THIRD_PARTY_NOTICES.txt\n"
            "  python -B scripts/verify_candidates.py --local ./repo --no-registries\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"ShipSafe OSS {SHIPSAFE_VERSION}")
    parser.add_argument("--input", type=pathlib.Path, default=DEFAULT_INPUT_CSV)
    parser.add_argument("--output", type=pathlib.Path, default=DEFAULT_OUTPUT_JSON)
    parser.add_argument("--top", type=int, default=6, help="Number of top breakout candidates to clone & scan")
    parser.add_argument("--no-registries", action="store_true", help="Offline dependency scan only")
    parser.add_argument(
        "--local",
        type=pathlib.Path,
        default=None,
        help="Audit a local repository directory or single lockfile/manifest (zero cloud upload)",
    )
    parser.add_argument(
        "--emit-report",
        type=pathlib.Path,
        default=None,
        help="Optional Markdown compliance report output path when using --local",
    )
    parser.add_argument(
        "--emit-cyclonedx",
        type=pathlib.Path,
        default=None,
        help="Optional CycloneDX 1.5 JSON SBOM output path when using --local",
    )
    parser.add_argument(
        "--emit-spdx",
        type=pathlib.Path,
        default=None,
        help="Optional SPDX 2.3 JSON SBOM output path when using --local",
    )
    parser.add_argument(
        "--emit-notices",
        type=pathlib.Path,
        default=None,
        help="Optional verbatim THIRD_PARTY_NOTICES.txt output path when using --local",
    )
    parser.add_argument(
        "--emit-exec-summary",
        type=pathlib.Path,
        default=None,
        help="Optional 1-page Executive Compliance Summary output path (.md + print-ready .html) when using --local",
    )
    parser.add_argument(
        "--brand-name",
        type=str,
        default="",
        help="Optional white-label agency/organization brand name for --emit-exec-summary",
    )
    parser.add_argument(
        "--policy",
        type=str,
        choices=("default", "eu-cra-2027", "strict-ma-diligence", "agency-handoff"),
        default="default",
        help="Compliance policy preset for local audit evaluation and PR gating",
    )
    parser.add_argument(
        "--check-slopsquatting",
        action="store_true",
        help="Run pre-install Slopsquatting & AI-hallucination checks (404, <30d age, edit-distance 1-2 typosquats)",
    )
    parser.add_argument(
        "--cyclonedx-version",
        type=str,
        choices=("1.5", "1.7"),
        default="1.5",
        help="CycloneDX SBOM spec version (1.5 default; 1.7 adds TLP, citations & AI/ML-BOM modelCards)",
    )
    parser.add_argument(
        "--spdx-version",
        type=str,
        choices=("2.3", "3.0.1"),
        default="2.3",
        help="SPDX SBOM spec version (2.3 default; 3.0.1 emits JSON-LD graph)",
    )
    parser.add_argument(
        "--fail-on-blocked",
        action="store_true",
        help="Exit with code 2 when any BLOCKED_* copyleft/proprietary trap is detected (CI PR gate)",
    )
    parser.add_argument(
        "--fail-on-caution",
        action="store_true",
        help="Exit with code 3 when CAUTION_REVIEW_REQUIRED / LGPL packages are detected (strict CI PR gate)",
    )
    parser.add_argument(
        "--github-step-summary",
        action="store_true",
        help="Append formatted compliance & drop-in replacement summary to $GITHUB_STEP_SUMMARY",
    )
    parser.add_argument(
        "--max-registry-checks",
        type=int,
        default=150,
        help="Max live registry lookups during --local audits (default: 150)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.local is not None:
        try:
            res = audit_local_target(
                args.local,
                check_registries=not args.no_registries,
                emit_report=args.emit_report,
                max_registry_checks=max(0, args.max_registry_checks),
                emit_cyclonedx=args.emit_cyclonedx,
                emit_spdx=args.emit_spdx,
                emit_notices=args.emit_notices,
                github_step_summary=args.github_step_summary,
                emit_exec_summary=args.emit_exec_summary,
                brand_name=args.brand_name,
                policy=args.policy,
                check_slopsquatting=args.check_slopsquatting,
                cyclonedx_version=args.cyclonedx_version,
                spdx_version=args.spdx_version,
            )
        except FileNotFoundError as exc:
            raise SystemExit(str(exc)) from None
        exec_md_written = None
        exec_html_written = None
        if args.emit_exec_summary is not None:
            if args.emit_exec_summary.suffix.lower() in (".html", ".htm"):
                exec_html_written = str(args.emit_exec_summary)
                exec_md_written = str(args.emit_exec_summary.with_suffix(".md"))
            else:
                exec_md_written = str(args.emit_exec_summary)
                exec_html_written = str(args.emit_exec_summary.with_suffix(".html"))
        print(
            json.dumps(
                {
                    "status": "ok",
                    "mode": "local_compliance_audit",
                    "target": str(args.local),
                    "legal_status": res["legal_status"],
                    "policy_preset": res.get("policy_preset", args.policy),
                    "osv_status": res.get("osv_status", "not run"),
                    "osv_checked_count": res.get("osv_checked_count", 0),
                    "osv_vuln_count": res.get("osv_vuln_count"),
                    "osv_kev_count": res.get("osv_kev_count"),
                    "slopsquatting_alerts_count": len(res.get("slopsquatting_alerts") or []),
                    "runtime_dep_count": res["runtime_dep_count"],
                    "transitive_dep_count": res["transitive_dep_count"],
                    "lockfiles_parsed": res["lockfiles_parsed"],
                    "registry_deps_checked": res["registry_deps_checked"],
                    "blocked_count": len(res["blocked_dependencies"]),
                    "caution_count": len(res["caution_dependencies"]),
                    "unresolved_count": len(res.get("unresolved_dependencies") or []),
                    "dockerfiles_analyzed": len(res.get("dockerfile_analysis") or []),
                    "compose_files_analyzed": len(res.get("docker_compose_analysis") or []),
                    "infra_findings_count": len(res.get("infra_findings") or []),
                    "terraform_provider_count": len((res.get("terraform_analysis") or {}).get("providers") or []),
                    "terraform_module_count": len((res.get("terraform_analysis") or {}).get("modules") or []),
                    "cpp_dep_count": int((res.get("cpp_analysis") or {}).get("cpp_dep_count", 0)),
                    "vendored_copyleft_files_count": int(
                        (res.get("vendored_copyleft_headers") or {}).get("copyleft_file_count", 0)
                    ),
                    "agent_instructions_verdict": (res.get("agent_instruction_scan") or {}).get(
                        "verdict", "SAFE_AGENT_INSTRUCTIONS"
                    ),
                    "agent_instructions_findings_count": len(
                        (res.get("agent_instruction_scan") or {}).get("findings") or []
                    ),
                    "report_written": str(args.emit_report) if args.emit_report else None,
                    "cyclonedx_written": str(args.emit_cyclonedx) if args.emit_cyclonedx else None,
                    "spdx_written": str(args.emit_spdx) if args.emit_spdx else None,
                    "notices_written": str(args.emit_notices) if args.emit_notices else None,
                    "exec_summary_md_written": exec_md_written,
                    "exec_summary_html_written": exec_html_written,
                    "disclaimer": SHORT_DISCLAIMER,
                },
                indent=2,
            )
        )
        is_blocked = str(res["legal_status"]).startswith("BLOCKED_")
        is_caution = str(res["legal_status"]).startswith("CAUTION_")
        has_cves = (res.get("osv_vuln_count") or 0) > 0
        has_unresolved = len(res.get("unresolved_dependencies") or []) > 0
        if args.fail_on_blocked:
            if is_blocked:
                return 2
            if args.policy == "eu-cra-2027" and has_cves:
                return 2
            if args.policy == "strict-ma-diligence" and (is_caution or has_unresolved):
                return 2
        if args.fail_on_caution and is_caution:
            return 3
        return 0

    if not args.input.exists():
        raise SystemExit(f"Input CSV not found: {args.input}. Run export_from_db.py first.")

    with args.input.open("r", encoding="utf-8") as f:
        candidates = list(csv.DictReader(f))[: max(1, args.top)]

    results: list[dict[str, Any]] = []
    for row in candidates:
        res = clone_and_verify(row, check_registries=not args.no_registries)
        results.append(res)

    payload = {
        "verified_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "source_csv": str(args.input.relative_to(WORKSPACE_ROOT))
        if args.input.is_relative_to(WORKSPACE_ROOT)
        else str(args.input),
        "candidates_scanned": len(results),
        "passed_count": sum(1 for r in results if r["legal_status"] == "PASS_COMMERCIAL_SAFE"),
        "blocked_count": sum(1 for r in results if r["legal_status"].startswith("BLOCKED_")),
        "caution_count": sum(1 for r in results if r["legal_status"].startswith("CAUTION_")),
        "results": results,
        "disclaimer": SHORT_DISCLAIMER,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(
        json.dumps(
            {
                "status": "ok",
                "scanned": payload["candidates_scanned"],
                "passed": payload["passed_count"],
                "blocked": payload["blocked_count"],
                "caution": payload["caution_count"],
                "output": str(args.output),
                "disclaimer": SHORT_DISCLAIMER,
            }
        )
    )
    return 0


def cli_main(argv: list[str] | None = None) -> int:
    """Console entry point for `shipsafe`; print help instead of running the pipeline with no args."""
    effective_args = sys.argv[1:] if argv is None else list(argv)
    if not effective_args:
        build_arg_parser().print_help()
        return 0
    return main(effective_args)


if __name__ == "__main__":
    raise SystemExit(main())
