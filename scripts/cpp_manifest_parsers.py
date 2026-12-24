"""
Pure-stdlib C/C++ native dependency manifest parsers (OPP-13).

Supports:
- `vcpkg.json` (vcpkg manifest mode, builtin-baseline, overrides, features)
- `conanfile.txt` (`[requires]`, `[tool_requires]`, `[build_requires]`, `[generators]`)
- `CMakeLists.txt` (`find_package`, `FetchContent_Declare`, `ExternalProject_Add`)

Zero external pip dependencies; never executes CMake or any parsed content.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
from typing import Any

# Known copyleft / proprietary C/C++ packages (offline signal only; versions vary).
CPP_COPYLEFT_PACKAGES: dict[str, str] = {
    "readline": "GPL-3.0",
    "libreadline": "GPL-3.0",
    "gnureadline": "GPL-3.0",
    "mysql": "GPL-2.0",
    "libmysql": "GPL-2.0",
    "libmysqlclient": "GPL-2.0",
    "mysqlclient": "GPL-2.0",
    "mysql-connector-cpp": "GPL-2.0",
    "mariadb-connector-c": "LGPL-2.1",
    "qt": "LGPL-3.0",
    "qt5": "LGPL-3.0",
    "qt6": "LGPL-3.0",
    "qtbase": "LGPL-3.0",
    "qt5-base": "LGPL-3.0",
    "qt6-base": "LGPL-3.0",
    "gtk": "LGPL-2.1",
    "gtk3": "LGPL-2.1",
    "gtkmm": "LGPL-2.1",
    "poppler": "GPL-2.0",
    "x264": "GPL-2.0",
    "x265": "GPL-2.0",
    "unrar": "UnRAR-Proprietary",
    "libunrar": "UnRAR-Proprietary",
    "ffmpeg": "LGPL-2.1",
    "gnutls": "LGPL-2.1",
}

_SEVERITY_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_MUTABLE_REFS = {"main", "master", "head", "develop", "dev", "trunk", "latest"}
_CPP_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    "dist", "build", "target", "coverage", "_deps", ".terraform", ".next",
}
_CMAKE_KEYWORDS = {
    "GIT_REPOSITORY", "GIT_TAG", "GIT_SHALLOW", "GIT_PROGRESS", "GIT_SUBMODULES",
    "URL", "URL_HASH", "URL_MD5", "SOURCE_DIR", "DOWNLOAD_NAME", "SOURCE_SUBDIR",
    "PREFIX", "SVN_REPOSITORY", "SVN_REVISION", "HG_REPOSITORY", "HG_TAG",
    "DOWNLOAD_NO_EXTRACT", "EXCLUDE_FROM_ALL", "SYSTEM", "OVERRIDE_FIND_PACKAGE",
}


def _highest_severity(findings: list[dict[str, Any]]) -> str:
    best = "none"
    for f in findings:
        sev = str(f.get("severity") or "low")
        if _SEVERITY_ORDER.get(sev, 0) > _SEVERITY_ORDER.get(best, 0):
            best = sev
    return best


def classify_cpp_package(package_name: str) -> str | None:
    """Return a known restricted license for a C/C++ package name, or None."""
    norm = str(package_name or "").strip().lower()
    if not norm:
        return None
    candidates = [norm, norm.replace("_", "-"), norm.replace("-", "_")]
    for cand in candidates:
        if cand in CPP_COPYLEFT_PACKAGES:
            return CPP_COPYLEFT_PACKAGES[cand]
    return None


def _restricted_finding(eco: str, pkg: str, source: str, line: int = 0) -> dict[str, Any] | None:
    lic = classify_cpp_package(pkg)
    if not lic:
        return None
    low = lic.upper()
    is_blocked = "GPL" in low and "LGPL" not in low or "UNRAR" in low or "PROPRIETARY" in low
    severity = "high" if is_blocked else "medium"
    return {
        "rule_id": "CPP_RESTRICTED_DEPENDENCY",
        "severity": severity,
        "message": f"{eco} dependency `{pkg}` is known `{lic}` copyleft/restricted.",
        "file": source,
        "line": line,
        "evidence": pkg,
        "ecosystem": eco,
        "package": pkg,
        "license": lic,
        "blocking": is_blocked,
    }


def _normalize_dep(
    eco: str,
    package: str,
    version: str = "",
    source: str = "",
    line: int = 0,
    **extra: Any,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "ecosystem": eco,
        "package": package,
        "version": version,
        "source": source,
        "line": line,
    }
    item.update(extra)
    return item


# ---------------------------------------------------------------------------
# vcpkg.json
# ---------------------------------------------------------------------------

def parse_vcpkg_json(text: str, rel_path: str = "vcpkg.json") -> dict[str, Any]:
    """Parse a vcpkg manifest (`vcpkg.json`) into dependencies + findings."""
    findings: list[dict[str, Any]] = []
    dependencies: list[dict[str, Any]] = []

    try:
        data = json.loads(text)
    except ValueError as exc:
        findings.append(
            {
                "rule_id": "CPP_INVALID_MANIFEST",
                "severity": "medium",
                "message": f"Invalid vcpkg.json: {exc}",
                "file": rel_path,
                "line": 1,
                "evidence": rel_path,
            }
        )
        return {
            "file": rel_path,
            "kind": "vcpkg",
            "dependencies": [],
            "findings": findings,
            "highest_severity": _highest_severity(findings),
        }

    if not isinstance(data, dict):
        findings.append(
            {
                "rule_id": "CPP_INVALID_MANIFEST",
                "severity": "medium",
                "message": "vcpkg.json root must be a JSON object.",
                "file": rel_path,
                "line": 1,
                "evidence": rel_path,
            }
        )
        return {
            "file": rel_path,
            "kind": "vcpkg",
            "dependencies": [],
            "findings": findings,
            "highest_severity": _highest_severity(findings),
        }

    baseline = data.get("builtin-baseline")
    if not baseline:
        findings.append(
            {
                "rule_id": "VCPKG_MISSING_BUILTIN_BASELINE",
                "severity": "low",
                "message": "vcpkg.json has no `builtin-baseline` commit (registry versions are not pinned).",
                "file": rel_path,
                "line": 1,
                "evidence": "builtin-baseline missing",
            }
        )

    overrides: dict[str, str] = {}
    for ov in data.get("overrides") or []:
        if isinstance(ov, dict) and ov.get("name"):
            ver = ov.get("version") or ov.get("version-semver") or ov.get("version-date") or ov.get("version-string") or ""
            overrides[str(ov["name"]).lower()] = str(ver)

    raw_deps = data.get("dependencies") or []
    if isinstance(raw_deps, list):
        for entry in raw_deps:
            name = ""
            version = ""
            features: list[str] = []
            if isinstance(entry, str):
                name = entry.strip()
            elif isinstance(entry, dict):
                name = str(entry.get("name") or "").strip()
                version = str(entry.get("version>=") or entry.get("version") or entry.get("version-string") or "").strip()
                feats = entry.get("features") or []
                if isinstance(feats, list):
                    features = [str(f) for f in feats]
            if not name:
                continue
            if not version:
                version = overrides.get(name.lower(), "")
            dependencies.append(
                _normalize_dep("vcpkg", name, version, rel_path, 0, features=features)
            )
            rf = _restricted_finding("vcpkg", name, rel_path)
            if rf:
                findings.append(rf)

    return {
        "file": rel_path,
        "kind": "vcpkg",
        "name": str(data.get("name") or ""),
        "version": str(data.get("version") or data.get("version-semver") or ""),
        "builtin_baseline": str(baseline or ""),
        "dependencies": dependencies,
        "findings": findings,
        "highest_severity": _highest_severity(findings),
    }


# ---------------------------------------------------------------------------
# conanfile.txt
# ---------------------------------------------------------------------------

def _parse_conan_ref(ref: str) -> tuple[str, str]:
    cleaned = ref.strip()
    if "/" not in cleaned:
        return cleaned, ""
    name, rest = cleaned.split("/", 1)
    version = rest.split("@", 1)[0].split("#", 1)[0].strip()
    return name.strip(), version


def parse_conanfile_txt(text: str, rel_path: str = "conanfile.txt") -> dict[str, Any]:
    """Parse a Conan 1/2 `conanfile.txt` into requires/tool_requires + findings."""
    findings: list[dict[str, Any]] = []
    requires_list: list[dict[str, Any]] = []
    tool_requirements: list[dict[str, Any]] = []
    generators: list[str] = []
    section = ""

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if section in ("requires", "tool_requires", "build_requires"):
            ref = line.strip()
            name, version = _parse_conan_ref(ref)
            if not name:
                continue
            bucket = requires_list if section == "requires" else tool_requirements
            bucket.append(
                _normalize_dep("conan", name, version, rel_path, lineno)
            )
            if section == "requires":
                rf = _restricted_finding("conan", name, rel_path, lineno)
                if rf:
                    findings.append(rf)
        elif section == "generators":
            generators.append(line)

    dependencies = requires_list + tool_requirements
    return {
        "file": rel_path,
        "kind": "conan",
        "dependencies": dependencies,
        "requires": requires_list,
        "tool_requirements": tool_requirements,
        "generators": generators,
        "findings": findings,
        "highest_severity": _highest_severity(findings),
    }


# ---------------------------------------------------------------------------
# CMakeLists.txt
# ---------------------------------------------------------------------------

def _iter_cmake_commands(text: str) -> list[tuple[str, str, int]]:
    """Yield (command_name_lower, raw_args, line_no) for each CMake command invocation."""
    commands: list[tuple[str, str, int]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "#":
            if text.startswith("#[[", i):
                end = text.find("]]", i + 3)
                i = n if end == -1 else end + 2
                continue
            nl = text.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        if ch.isalpha() or ch == "_":
            j = i
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            k = j
            while k < n and text[k] in " \t\r\n":
                k += 1
            if k < n and text[k] == "(":
                depth = 0
                in_q = False
                m = k
                while m < n:
                    c = text[m]
                    if in_q:
                        if c == "\\":
                            m += 2
                            continue
                        if c == '"':
                            in_q = False
                    else:
                        if c == '"':
                            in_q = True
                        elif c == "#":
                            nl = text.find("\n", m)
                            if nl == -1:
                                m = n
                                continue
                            m = nl + 1
                            continue
                        elif c == "(":
                            depth += 1
                        elif c == ")":
                            depth -= 1
                            if depth == 0:
                                break
                    m += 1
                args = text[k + 1:m]
                line_no = text.count("\n", 0, i) + 1
                commands.append((text[i:j].lower(), args, line_no))
                i = m + 1
                continue
            i = j
            continue
        i += 1
    return commands


def _tokenize_cmake_args(args: str) -> list[str]:
    tokens: list[str] = []
    i = 0
    n = len(args)
    while i < n:
        c = args[i]
        if c.isspace():
            i += 1
            continue
        if c == '"':
            j = i + 1
            buf: list[str] = []
            while j < n and args[j] != '"':
                if args[j] == "\\" and j + 1 < n:
                    buf.append(args[j + 1])
                    j += 2
                else:
                    buf.append(args[j])
                    j += 1
            tokens.append("".join(buf))
            i = j + 1
            continue
        j = i
        while j < n and not args[j].isspace() and args[j] != '"':
            j += 1
        tokens.append(args[i:j])
        i = j
    return tokens


def _parse_fetch_args(tokens: list[str]) -> tuple[str, dict[str, str]]:
    name = tokens[0] if tokens else ""
    kwargs: dict[str, str] = {}
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        upper = tok.upper()
        if upper in _CMAKE_KEYWORDS:
            if i + 1 < len(tokens) and tokens[i + 1].upper() not in _CMAKE_KEYWORDS:
                kwargs[upper] = tokens[i + 1]
                i += 2
                continue
            kwargs[upper] = ""
            i += 1
            continue
        i += 1
    return name, kwargs


def parse_cmakelists(text: str, rel_path: str = "CMakeLists.txt") -> dict[str, Any]:
    """Parse `find_package`, `FetchContent_Declare`, and `ExternalProject_Add` calls."""
    findings: list[dict[str, Any]] = []
    dependencies: list[dict[str, Any]] = []
    find_packages: list[dict[str, Any]] = []
    fetch_content: list[dict[str, Any]] = []

    for cmd, raw_args, line_no in _iter_cmake_commands(text):
        tokens = _tokenize_cmake_args(raw_args)
        if cmd == "find_package":
            if not tokens:
                continue
            pkg = tokens[0].strip()
            if not pkg or "${" in pkg:
                continue
            version = ""
            if len(tokens) > 1 and re.match(r"^[vV]?\d", tokens[1]):
                version = tokens[1].lstrip("vV")
            required = any(t.upper() == "REQUIRED" for t in tokens[1:])
            dep = _normalize_dep("cmake", pkg, version, rel_path, line_no, required=required)
            dependencies.append(dep)
            find_packages.append(dep)
            rf = _restricted_finding("cmake", pkg, rel_path, line_no)
            if rf:
                findings.append(rf)

        elif cmd in ("fetchcontent_declare", "externalproject_add"):
            if not tokens:
                continue
            name, kwargs = _parse_fetch_args(tokens)
            if not name:
                continue
            git_repo = kwargs.get("GIT_REPOSITORY", "")
            git_tag = kwargs.get("GIT_TAG", "")
            url = kwargs.get("URL", "")
            url_hash = kwargs.get("URL_HASH", "") or kwargs.get("URL_MD5", "")
            source_url = git_repo or url or kwargs.get("SVN_REPOSITORY", "") or kwargs.get("HG_REPOSITORY", "")
            version = git_tag or url_hash or ""
            dep = _normalize_dep(
                "cmake_fetchcontent",
                name,
                version,
                rel_path,
                line_no,
                source_url=source_url,
                git_tag=git_tag,
                url_hash=url_hash,
                fetch_command=cmd,
            )
            dependencies.append(dep)
            fetch_content.append(dep)

            if git_repo:
                if not git_tag:
                    findings.append(
                        {
                            "rule_id": "CMAKE_FETCHCONTENT_UNPINNED_GIT_REF",
                            "severity": "medium",
                            "message": f"`{cmd}` for `{name}` clones `{git_repo}` without `GIT_TAG`.",
                            "file": rel_path,
                            "line": line_no,
                            "evidence": f"{cmd}({name} GIT_REPOSITORY {git_repo})",
                        }
                    )
                elif git_tag.lower() in _MUTABLE_REFS:
                    findings.append(
                        {
                            "rule_id": "CMAKE_FETCHCONTENT_MUTABLE_REF",
                            "severity": "medium",
                            "message": f"`{cmd}` for `{name}` tracks mutable ref `{git_tag}`.",
                            "file": rel_path,
                            "line": line_no,
                            "evidence": f"{cmd}({name} GIT_TAG {git_tag})",
                        }
                    )
            elif url and not url_hash:
                findings.append(
                    {
                        "rule_id": "CMAKE_FETCHCONTENT_NO_URL_HASH",
                        "severity": "medium",
                        "message": f"`{cmd}` for `{name}` downloads `{url}` without `URL_HASH`.",
                        "file": rel_path,
                        "line": line_no,
                        "evidence": f"{cmd}({name} URL {url})",
                    }
                )
            rf = _restricted_finding("cmake_fetchcontent", name, rel_path, line_no)
            if rf:
                findings.append(rf)

    return {
        "file": rel_path,
        "kind": "cmake",
        "dependencies": dependencies,
        "find_packages": find_packages,
        "fetch_content": fetch_content,
        "findings": findings,
        "highest_severity": _highest_severity(findings),
    }


# ---------------------------------------------------------------------------
# Repository-level C/C++ scan
# ---------------------------------------------------------------------------

def scan_cpp_manifests(repo_dir: pathlib.Path, max_depth: int = 3) -> dict[str, Any]:
    """Find and parse vcpkg.json / conanfile.txt / CMakeLists.txt in a repository."""
    files_scanned: list[str] = []
    dependencies: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    restricted: dict[tuple[str, str], dict[str, Any]] = {}
    manifests: dict[str, Any] = {"vcpkg": [], "conan": [], "cmake": []}

    root_depth = len(repo_dir.resolve().parts)
    candidates: list[pathlib.Path] = []
    for root, dirs, files in os.walk(repo_dir):
        root_path = pathlib.Path(root)
        depth = len(root_path.resolve().parts) - root_depth
        dirs[:] = sorted(
            d for d in dirs
            if d not in _CPP_SKIP_DIRS and not d.startswith(".") and depth < max_depth
        )
        for fname in sorted(files):
            low = fname.lower()
            if low in ("vcpkg.json", "conanfile.txt", "cmakelists.txt"):
                candidates.append(root_path / fname)

    counts = {"vcpkg": 0, "conan": 0, "cmake": 0}
    limits = {"vcpkg": 10, "conan": 10, "cmake": 20}
    for path in candidates:
        try:
            size = path.stat().st_size
            if size > 600_000:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = path.relative_to(repo_dir).as_posix()
        low = path.name.lower()
        if low == "vcpkg.json":
            kind = "vcpkg"
            if counts[kind] >= limits[kind]:
                continue
            res = parse_vcpkg_json(text, rel)
        elif low == "conanfile.txt":
            kind = "conan"
            if counts[kind] >= limits[kind]:
                continue
            res = parse_conanfile_txt(text, rel)
        else:
            kind = "cmake"
            if counts[kind] >= limits[kind]:
                continue
            res = parse_cmakelists(text, rel)
        counts[kind] += 1
        files_scanned.append(rel)
        manifests[kind].append(res)
        dependencies.extend(res["dependencies"])
        findings.extend(res["findings"])

    for dep in dependencies:
        lic = classify_cpp_package(dep["package"])
        if not lic:
            continue
        key = (dep["ecosystem"], dep["package"].lower())
        if key in restricted:
            continue
        restricted[key] = {
            "ecosystem": dep["ecosystem"],
            "package": dep["package"],
            "license": lic,
            "source": dep.get("source", ""),
        }

    findings.sort(key=lambda f: (f.get("file", ""), f.get("line", 0), f.get("rule_id", "")))
    return {
        "files_scanned": files_scanned,
        "dependencies": dependencies,
        "restricted_dependencies": list(restricted.values()),
        "findings": findings,
        "manifests": manifests,
        "cpp_dep_count": len(dependencies),
        "highest_severity": _highest_severity(findings),
    }
