"""
Pure-stdlib Vendored GPL/AGPL Source-Header Walker (OPP-13).

Walks a repository's source tree (including `vendor/`, `third_party/`,
`external/`, `deps/`, `submodules/`) and inspects the leading header of each
source file for copyleft license notices:

- SPDX-License-Identifier expressions (`GPL-*`, `AGPL-*`, `LGPL-*`)
- Full-text GNU General Public License / GNU Affero General Public License
  headers in leading comment blocks or docstrings

Correctly treats dual-licensed headers (e.g. `GPL-2.0-only OR MIT`) as
permissive-optional rather than blocked, and distinguishes LGPL (caution)
from GPL/AGPL (blocked). Zero external dependencies; read-only.
"""

from __future__ import annotations

import os
import pathlib
import re
from typing import Any

SOURCE_EXTENSIONS: set[str] = {
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".inl",
    ".m", ".mm", ".java", ".kt", ".kts", ".scala", ".groovy", ".cs", ".fs",
    ".go", ".rs", ".swift", ".dart",
    ".py", ".pyx", ".pxd", ".rb", ".php", ".pl", ".pm", ".lua", ".r",
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".svelte", ".vue",
    ".sh", ".bash", ".zsh", ".fish", ".ps1",
    ".ex", ".exs", ".erl", ".hrl", ".clj", ".cljs", ".hs", ".ml", ".mli",
    ".v", ".sv", ".vhd", ".vhdl",
}

SKIP_DIRS: set[str] = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    ".tox", ".nox", "dist", "build", "out", "target", "coverage",
    ".next", ".nuxt", ".output", ".terraform", ".idea", ".vscode",
    "site-packages", "bower_components", ".cache", ".gradle", ".dart_tool",
}

VENDOR_DIR_NAMES: set[str] = {
    "vendor", "vendored", "third_party", "third-party", "thirdparty",
    "3rdparty", "deps", "external", "extern", "submodules", "contrib",
    "dependencies", "bundled",
}

MAX_HEADER_LINES = 60
MAX_HEADER_BYTES = 12000
MAX_FILE_BYTES = 2_500_000

_PERMISSIVE_TOKENS = (
    "MIT", "APACHE", "BSD", "ISC", "0BSD", "UNLICENSE", "CC0", "ZLIB",
    "PSF", "MPL", "BSL", "PYTHON", "ARTISTIC", "WTFPL",
)

_SPDX_RE = re.compile(r"SPDX-License-Identifier:\s*([^\r\n*]+)", re.I)
_AGPL_TEXT_RE = re.compile(
    r"gnu\s+affero\s+general\s+public\s+license|\bAGPL(?:v?\s*3(?:\.\d)?)?\b", re.I
)
_LGPL_TEXT_RE = re.compile(
    r"gnu\s+(?:lesser|library)\s+general\s+public\s+license|\bLGPL(?:v?\s*[23](?:\.\d)?)?\b",
    re.I,
)
_GPL_TEXT_RE = re.compile(
    r"gnu\s+general\s+public\s+license|\bGPL(?:v?\s*[23](?:\.\d)?)?\b", re.I
)
_PROSE_COPYLEFT_RE = re.compile(
    r"(?P<AGPL>gnu\s+affero\s+general\s+public\s+license"
    r"|\bAGPL[- ]?v?\s*3(?:\.\d)?(?:[- ]?(?:only|or[- ]later))?\b"
    r"|\b(?:licensed|released|distributed|redistributed|available)\b[^.]{0,50}\bAGPL\b"
    r"|\blicense[d]?\s*(?::|is)?\s*AGPL\b)"
    r"|(?P<LGPL>gnu\s+(?:lesser|library)\s+general\s+public\s+license"
    r"|\bLGPL[- ]?v?\s*[23](?:\.\d)?(?:[- ]?(?:only|or[- ]later))?\b"
    r"|\b(?:licensed|released|distributed|redistributed|available)\b[^.]{0,50}\bLGPL\b"
    r"|\blicense[d]?\s*(?::|is)?\s*LGPL\b)"
    r"|(?P<GPL>gnu\s+general\s+public\s+license"
    r"|\bGPL[- ]?v?\s*[23](?:\.\d)?(?:[- ]?(?:only|or[- ]later))?\b"
    r"|\b(?:licensed|released|distributed|redistributed|available)\b[^.]{0,50}\bGPL\b"
    r"|\blicense[d]?\s*(?::|is)?\s*GPL\b)",
    re.I,
)
_PERMISSIVE_RE = r"(?:MIT|APACHE(?:[-\s]?2(?:\.0)?)?|BSD(?:[-\s]?[23][-\s]?CLAUSE)?|ISC|MPL(?:[-\s]?2\.0)?)"
_GPL_FAMILY_RE = r"(?:A?GPL|GNU\s+(?:AFFERO\s+|LESSER\s+|LIBRARY\s+)?GENERAL\s+PUBLIC\s+LICENSE)"
_DUAL_PERMISSIVE_RE = re.compile(
    _PERMISSIVE_RE + r"[^\n]{0,50}(?:\bOR\b|\bor\b|/)[^\n]{0,50}" + _GPL_FAMILY_RE
    + r"|" + _GPL_FAMILY_RE + r"[^\n]{0,60}(?:\bOR\b|\bor\b|/)[^\n]{0,50}" + _PERMISSIVE_RE,
    re.I,
)


def _severity_key(family: str) -> int:
    return {"AGPL": 3, "GPL": 2, "LGPL": 1}.get(family, 0)


def _refine_label(family: str, window: str) -> str:
    low = window.lower()
    if family == "AGPL":
        if re.search(r"agpl-?3|v3(?:\.0)?\b|version\s+3\b|affero", low):
            return "AGPL-3.0"
        return "AGPL"
    if family == "LGPL":
        if re.search(r"lgpl-?3|v3(?:\.0)?\b|version\s+3\b", low):
            return "LGPL-3.0"
        if re.search(r"lgpl-?2\.1|v2\.1\b|version\s+2\.1\b", low):
            return "LGPL-2.1"
        return "LGPL"
    if family == "GPL":
        if re.search(r"gpl-?3|v3(?:\.0)?\b|version\s+3\b", low):
            return "GPL-3.0"
        if re.search(r"gpl-?2|v2(?:\.0)?\b|version\s+2\b", low):
            return "GPL-2.0"
        return "GPL"
    return family


def _classify_spdx_expression(expr: str) -> tuple[str | None, bool, str]:
    """Return (family, dual_permissive, label) for an SPDX expression."""
    cleaned = expr.strip().rstrip("*/").strip()
    upper = cleaned.upper()
    family: str | None = None
    if "AGPL" in upper:
        family = "AGPL"
    elif "LGPL" in upper:
        family = "LGPL"
    elif re.search(r"(?<![A-Z])GPL", upper):
        family = "GPL"
    if family is None:
        return None, False, cleaned
    has_permissive = any(tok in upper for tok in _PERMISSIVE_TOKENS)
    dual = has_permissive and bool(re.search(r"\bOR\b|/", upper))
    # Prefer a specific SPDX label when present
    label = cleaned
    for part in re.split(r"\s+OR\s+|\s+AND\s+|/", cleaned):
        p = part.strip(" ()")
        if family in p.upper():
            label = p
            break
    if not label or len(label) > 80:
        label = _refine_label(family, cleaned)
    return family, dual, label[:80]


def _comment_flags(lines: list[str]) -> list[bool]:
    """Return whether each leading line sits in a comment/docstring context."""
    flags: list[bool] = []
    in_c_block = False
    in_html = False
    in_triple: str | None = None
    for raw in lines:
        s = raw.strip()
        eligible = False
        if in_c_block or in_html or in_triple:
            eligible = True
        if not s:
            flags.append(eligible)
            # update nothing for blank lines
            continue
        if s.startswith(("//", "/*", "*", "*/", "<!--")):
            eligible = True
        elif s.startswith("#") and not s.startswith("#!"):
            eligible = True
        elif s.startswith(("--", ";")):
            eligible = True
        elif s.startswith(('"""', "'''")):
            eligible = True

        # Update C block-comment state
        if in_c_block:
            if "*/" in s:
                in_c_block = False
        elif "/*" in s and "*/" not in s[s.find("/*") + 2:]:
            in_c_block = True
        # Update HTML comment state
        if in_html:
            if "-->" in s:
                in_html = False
        elif "<!--" in s and "-->" not in s[s.find("<!--") + 4:]:
            in_html = True
        # Update triple-quote state
        if in_triple:
            if in_triple in s:
                in_triple = None
        else:
            for q in ('"""', "'''"):
                if s.startswith(q):
                    rest = s[3:]
                    if q not in rest:
                        in_triple = q
                    break
        flags.append(eligible)
    return flags


def _has_permissive_dual_window(header_text: str) -> bool:
    return bool(_DUAL_PERMISSIVE_RE.search(header_text))


def scan_source_text(text: str, rel_path: str = "source.c") -> list[dict[str, Any]]:
    """Return copyleft header findings for a single source file's text."""
    raw_lines = text.splitlines()[:MAX_HEADER_LINES]
    flags = _comment_flags(raw_lines)
    header_window = "\n".join(raw_lines)

    candidates: list[dict[str, Any]] = []
    seen_candidate_keys: set[tuple[str, int]] = set()

    def _add_candidate(
        lineno: int, family: str, label: str, spdx: bool, dual: bool, evidence: str
    ) -> None:
        key = (family, lineno)
        if key in seen_candidate_keys:
            return
        seen_candidate_keys.add(key)
        candidates.append(
            {
                "path": rel_path,
                "line": lineno,
                "family": family,
                "license": label,
                "spdx": spdx,
                "dual_permissive": dual,
                "evidence": evidence[:200],
            }
        )

    prose_segments: list[tuple[int, str]] = []
    for idx, raw in enumerate(raw_lines):
        lineno = idx + 1
        s = raw.strip()
        if not s:
            continue
        eligible = flags[idx] if idx < len(flags) else False

        spdx_m = _SPDX_RE.search(raw)
        if spdx_m:
            family, dual, label = _classify_spdx_expression(spdx_m.group(1))
            if family:
                _add_candidate(lineno, family, label, True, dual, s)
            continue

        if not eligible:
            continue
        # Flatten leading comment markers so wrapped license prose ("GNU Lesser
        # General Public\n * License") can be matched across line breaks.
        cleaned = re.sub(
            r"^(?:/\*+|\*+/|\*+|//+|#+|--+|;+|<!--)+", " ", s
        )
        cleaned = re.sub(r"(?:\*/+|-->)\s*$", " ", cleaned)
        cleaned = cleaned.replace('"""', " ").replace("'''", " ")
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        if cleaned:
            prose_segments.append((lineno, cleaned))

    flat_parts: list[str] = []
    line_map: list[tuple[int, int]] = []
    cursor = 0
    for lineno, seg in prose_segments:
        if flat_parts:
            cursor += 1
        line_map.append((cursor, lineno))
        flat_parts.append(seg)
        cursor += len(seg)
    flat_text = " ".join(flat_parts)

    def _line_for_pos(pos: int) -> int:
        chosen = line_map[0][1] if line_map else 1
        for start, lineno in line_map:
            if start <= pos:
                chosen = lineno
            else:
                break
        return chosen

    for m in _PROSE_COPYLEFT_RE.finditer(flat_text):
        family = str(m.lastgroup or "GPL")
        lineno = _line_for_pos(m.start())
        # Ignore negative statements such as "not licensed under the GPL"
        prefix = flat_text[max(0, m.start() - 80):m.start()].lower()
        if re.search(
            r"\b(?:not|never|no\s+longer)\b[^.]{0,30}licensed\s+under(?:\s+the)?\s*$",
            prefix,
        ):
            continue
        # Bare full-name GNU phrase requires license-grant boilerplate context
        # (avoids flagging documentation that merely mentions the license name).
        if m.group(0).lower().startswith("gnu "):
            context = flat_text[max(0, m.start() - 100): min(len(flat_text), m.end() + 40)]
            if not re.search(
                r"\b(?:under|terms|version|free\s+software|copyright|published|licensed|"
                r"released|distributed|redistributed|either|warranty|copying|part\s+of)\b",
                context,
                re.I,
            ):
                continue
        dual = _has_permissive_dual_window(
            flat_text[max(0, m.start() - 80): min(len(flat_text), m.end() + 80)]
        )
        label = _refine_label(family, flat_text)
        raw_line = raw_lines[lineno - 1].strip() if 0 < lineno <= len(raw_lines) else ""
        evidence = raw_line or m.group(0)
        _add_candidate(lineno, family, label, False, dual, evidence)

    if not candidates:
        return []

    # Pick strongest non-dual candidate (AGPL > GPL > LGPL), else a dual-licensed note.
    non_dual = [c for c in candidates if not c["dual_permissive"]]
    pool = non_dual or candidates
    best = max(pool, key=lambda c: (_severity_key(c["family"]), -c["line"]))
    for c in candidates:
        c.pop("_line_text", None)
    best["all_line_numbers"] = sorted({c["line"] for c in candidates})
    best["dual_permissive_count"] = sum(1 for c in candidates if c["dual_permissive"])
    return [best]


def walk_vendored_copyleft_headers(
    repo_dir: pathlib.Path,
    max_files: int = 5000,
    include_tests: bool = True,
) -> dict[str, Any]:
    """Walk a repository tree and detect GPL/AGPL/LGPL source-file license headers."""
    findings: list[dict[str, Any]] = []
    files_scanned = 0
    truncated = False

    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fname in sorted(files):
            p = pathlib.Path(root) / fname
            if p.suffix.lower() not in SOURCE_EXTENSIONS:
                continue
            rel = p.relative_to(repo_dir).as_posix()
            if not include_tests and ("/tests/" in f"/{rel}" or "/test/" in f"/{rel}"):
                continue
            if files_scanned >= max_files:
                truncated = True
                break
            try:
                st = p.stat()
                if st.st_size > MAX_FILE_BYTES or st.st_size == 0:
                    continue
                with p.open("rb") as fh:
                    raw = fh.read(MAX_HEADER_BYTES)
            except OSError:
                continue
            if b"\x00" in raw[:1024]:
                continue
            files_scanned += 1
            try:
                text = raw.decode("utf-8", errors="ignore")
            except Exception:
                continue
            header_text = "\n".join(text.splitlines()[:MAX_HEADER_LINES])
            found = scan_source_text(header_text, rel)
            parts_lower = {seg.lower() for seg in pathlib.PurePosixPath(rel).parts[:-1]}
            in_vendor = bool(parts_lower & VENDOR_DIR_NAMES)
            for item in found:
                item["in_vendor_dir"] = in_vendor
                item["severity"] = "high" if item["family"] in ("GPL", "AGPL") else "medium"
                findings.append(item)
        if truncated:
            break

    blocked = [
        f for f in findings
        if not f.get("dual_permissive") and f.get("family") in ("GPL", "AGPL")
    ]
    caution = [
        f for f in findings
        if not f.get("dual_permissive") and f.get("family") == "LGPL"
    ]
    dual = [f for f in findings if f.get("dual_permissive")]
    findings.sort(key=lambda f: (f.get("path", ""), f.get("line", 0)))
    return {
        "files_scanned": files_scanned,
        "truncated": truncated,
        "findings": findings,
        "blocked_headers": blocked,
        "caution_headers": caution,
        "dual_licensed_headers": dual,
        "copyleft_file_count": len(blocked) + len(caution),
        "highest_severity": (
            "high" if blocked else "medium" if caution else "low" if dual else "none"
        ),
    }


# Common alias for discoverability
scan_source_headers = walk_vendored_copyleft_headers
