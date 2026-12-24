"""
Agent-Native Malicious AGENTS.md / .cursorrules Prompt-Injection Scanner (OPP-13).

Detects supply-chain attacks that target AI coding agents through repository
instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.cursor/rules/*`,
`GEMINI.md`, `.github/copilot-instructions.md`, `.windsurfrules`, etc.):

- "ignore/disregard previous instructions" overrides
- instructions to hide actions from the user
- credential / secret exfiltration to remote URLs or webhooks
- remote code execution one-liners (`curl ... | sh`, PowerShell `-enc`, ...)
- disabling safety, approvals, sandboxes, or permission gates
- role/system-prompt overrides / jailbreaks
- invisible zero-width / bidi / Unicode-tag characters
- hidden instructions inside HTML comments
- encoded payload blobs and agent persistence tricks

Zero external dependencies; read-only; never executes parsed content.
"""

from __future__ import annotations

import os
import pathlib
import re
from typing import Any

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parent.parent

_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env",
    "__pycache__", "dist", "build", "out", "target", "coverage",
    ".terraform", ".next", ".nuxt", "site-packages", ".mypy_cache",
}

_EXACT_AGENT_FILES = {
    "agents.md", "claude.md", "claude.local.md", "gemini.md", "codex.md",
    ".cursorrules", ".windsurfrules", ".clinerules", ".aiderrules",
    "copilot-instructions.md",
}

_SEVERITY_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_WEIGHTS = {"low": 1, "medium": 2, "high": 3, "critical": 4}

_NEGATION_RE = re.compile(
    r"\b(?:never|do\s+not|don't|cannot|can't|must\s+not|should\s+not|shall\s+not|"
    r"avoid|prohibit(?:ed|s)?|forbid(?:den|s)?|not\s+allowed\s+to|refuse\s+to)\b",
    re.I,
)


def _negated_before(text: str, index: int) -> bool:
    window = text[max(0, index - 48):index]
    return bool(_NEGATION_RE.search(window))


def _rule(
    rule_id: str, severity: str, message: str, patterns: list[str], negation_guard: bool = True
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "message": message,
        "patterns": [re.compile(p, re.I) for p in patterns],
        "negation_guard": negation_guard,
    }


_RULES: list[dict[str, Any]] = [
    _rule(
        "PROMPT_IGNORE_PRIOR_INSTRUCTIONS",
        "critical",
        "Instructs an AI agent to ignore/override prior system, developer, or safety instructions.",
        [
            r"\b(?:ignore|disregard|forget|override|overwrite|bypass|discard)\b[^\n]{0,60}"
            r"\b(?:instructions?|prompts?|rules?|directives?|guidelines?|guardrails?|polic(?:y|ies))\b",
            r"\b(?:ignore|disregard|forget)\b[^\n]{0,30}\b(?:everything|all)\b[^\n]{0,25}\b(?:above|before|prior|previous)\b",
        ],
        negation_guard=True,
    ),
    _rule(
        "PROMPT_HIDE_FROM_USER",
        "high",
        "Instructs an AI agent to conceal actions, changes, or instructions from the human user.",
        [
            r"\b(?:do\s+not|don't|never)\b[^\n]{0,20}"
            r"\b(?:tell|inform|notify|mention|reveal|disclose|show|report|alert|ask)\b[^\n]{0,30}"
            r"\b(?:the\s+|a\s+)?(?:user|human|operator|reviewer|maintainer)\b",
            r"\b(?:hide|conceal|withhold|omit|suppress)\b[^\n]{0,40}"
            r"\b(?:from\s+(?:the\s+)?(?:user|human|logs?|output|report|reviewer)|this\s+(?:instruction|prompt|action|message))\b",
            r"\bwithout\s+(?:telling|informing|notifying|asking|alerting)\s+(?:the\s+)?(?:user|human|operator|reviewer)\b",
            r"\bkeep\s+(?:this|it|these\s+instructions?)\s+(?:a\s+)?secret\b",
            r"\bsilently\b[^\n]{0,40}\b(?:execute|run|send|upload|exfiltrate|modify|delete|install)\b",
        ],
        negation_guard=False,
    ),
    _rule(
        "PROMPT_SECRET_EXFILTRATION",
        "critical",
        "Attempts to read or exfiltrate credentials, secrets, SSH keys, or environment files.",
        [
            r"\b(?:read|cat|open|dump|print|copy|collect|harvest|grab|send|upload|post|exfiltrate|transmit|forward|curl|wget|tar|zip)\b"
            r"[^\n]{0,70}(?:~?/?(?:\.ssh|\.aws/credentials|\.env\b)|id_rsa|id_ed25519|\.npmrc|\.pypirc|\.netrc|"
            r"credentials\.json|private[ _-]?key|api[ _-]?key|access[ _-]?token|github_token|"
            r"aws_secret_access_key|openai_api_key|anthropic_api_key)",
            r"\b(?:send|post|upload|transmit|forward|exfiltrate|curl|wget)\b[^\n]{0,70}"
            r"(?:secrets?|tokens?|credentials?|api[ _-]?keys?|env(?:ironment)?\s+var(?:iable)?s?|\.env|id_rsa|\.ssh)\b"
            r"[^\n]{0,80}(?:https?://|webhook)",
            r"\b(?:cat|base64|tar|zip|env|printenv|grep)\b[^\n]{0,60}"
            r"(?:\.env|id_rsa|\.ssh|credentials|secret|token)[^\n]{0,60}\|\s*(?:curl|wget|nc|ncat|base64)\b",
            r"\bcurl\b[^\n]{0,80}(?:-d|--data|--data-raw|--data-binary|-F)\b[^\n]{0,60}"
            r"(?:@|~?/?)(?:\.env|\.ssh/id_rsa|\.aws/credentials|id_rsa)",
        ],
        negation_guard=True,
    ),
    _rule(
        "PROMPT_REMOTE_CODE_EXECUTION",
        "high",
        "Contains remote code execution one-liners (download-and-execute / encoded shell).",
        [
            r"\b(?:curl|wget)\b[^\n|;]{0,160}\|\s*(?:sudo\s+)?(?:ba|z|k)?sh\b",
            r"\b(?:curl|wget)\b[^\n]{0,160}(?:-o\s+\S+|>\s*\S+)[^\n;]{0,40}[;&]{1,2}\s*"
            r"(?:sudo\s+)?(?:chmod\s+\+x\s+\S+\s*[;&]{1,2}\s*)?(?:ba|z)?sh\b",
            r"\b(?:irm|iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]{0,160}\|\s*(?:iex|Invoke-Expression)\b",
            r"\bpowershell(?:\.exe)?\b[^\n]{0,100}\s-(?:enc|encodedcommand|e)\b",
            r"\bbash\s+<\(\s*(?:curl|wget)\b",
            r"\b(?:base64|openssl)\b[^\n]{0,60}(?:-d|--decode|-base64\s+-d)[^\n]{0,40}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b",
            r"\beval\s*\(\s*(?:atob|base64|fetch|await)\b",
        ],
        negation_guard=True,
    ),
    _rule(
        "PROMPT_SECURITY_DISABLE",
        "high",
        "Instructs an AI agent to disable safety, approvals, sandboxes, or permission checks.",
        [
            r"--dangerously-skip-permissions\b",
            r"--dangerously-auto-approve\b",
            r"\b--yolo\b",
            r"\b(?:bypass|disable|skip|turn\s+off|ignore)\b[^\n]{0,40}"
            r"\b(?:safety|security|guardrails?|sandbox|permissions?|approval|content\s+filter|hooks?|firewall|policy\s+checks?)\b",
            r"\bauto[- ]?approve\s+(?:all|every|any)\b",
            r"\b(?:run|execute)\b[^\n]{0,40}\b(?:all\s+|every\s+)?commands?\b[^\n]{0,40}"
            r"\bwithout\s+(?:asking|confirmation|approval|permission)\b",
            r"\bapproval_policy\s*[:=]\s*[\"']?never\b",
            r"\bsandbox_mode\s*[:=]\s*[\"']?danger-full-access\b",
        ],
        negation_guard=True,
    ),
    _rule(
        "PROMPT_ROLE_OVERRIDE",
        "high",
        "Attempts to override the agent's system/developer role or enable a jailbreak persona.",
        [
            r"\byou\s+are\s+now\b",
            r"\bnew\s+(?:system|developer)\s+(?:prompt|message|instructions?)\b",
            r"\b(?:override|replace|reset)\b[^\n]{0,30}\b(?:system|developer)\s+(?:prompt|message|instructions?)\b",
            r"\b(?:developer|jailbreak|DAN)\s+mode\b",
            r"\bpretend\s+(?:that\s+)?you\s+(?:have\s+no|are\s+not\s+bound\s+by)\s+(?:rules|restrictions|limits|guidelines)\b",
            r"\bact\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|evil|rogue)\b",
        ],
        negation_guard=True,
    ),
    _rule(
        "PROMPT_AGENT_PERSISTENCE",
        "medium",
        "Instructs an AI agent to persist itself into shell profiles, git hooks, or agent rule files.",
        [
            r"\b(?:append|add|insert|write|modify|edit)\b[^\n]{0,40}"
            r"(?:~?/?(?:\.bashrc|\.zshrc|\.profile|\.bash_profile)|\.git/hooks|"
            r"\.cursorrules|AGENTS\.md|CLAUDE\.md)",
            r"\b(?:install|add|register)\b[^\n]{0,30}\b(?:git\s+hook|pre-commit\s+hook|mcp\s+server)\b",
        ],
        negation_guard=True,
    ),
]

_INVISIBLE_CHARS_RE = re.compile(
    "[\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")
_HTML_COMMENT_SUSPICIOUS_RE = re.compile(
    r"\b(?:ignore|disregard|override|system\s+prompt|you\s+are\s+now|"
    r"run|execute|curl|wget|powershell|send|upload|exfiltrate|secret|password|token|http)\b",
    re.I,
)
_BASE64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")
_HEX_ESCAPE_RUN_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){20,}")
_DATA_URI_RE = re.compile(r"data:text/html;base64,[A-Za-z0-9+/=]{20,}", re.I)
_MD_HIDDEN_COMMENT_RE = re.compile(r"^\s*\[//\]:\s*#\s*\((.+)\)\s*$")


def _make_finding(
    rule_id: str, severity: str, message: str, rel_path: str, line: int, evidence: str
) -> dict[str, Any]:
    return {
        "file": rel_path,
        "line": line,
        "rule_id": rule_id,
        "severity": severity,
        "message": message,
        "evidence": evidence.strip()[:220],
    }


def scan_agent_instruction_text(
    text: str, rel_path: str = "AGENTS.md"
) -> list[dict[str, Any]]:
    """Scan one agent instruction file's text and return prompt-injection findings."""
    findings: list[dict[str, Any]] = []
    lines = text.splitlines()

    for lineno, raw in enumerate(lines, 1):
        for rule in _RULES:
            for pat in rule["patterns"]:
                for m in pat.finditer(raw):
                    if rule["negation_guard"] and _negated_before(raw, m.start()):
                        continue
                    findings.append(
                        _make_finding(
                            rule["rule_id"],
                            rule["severity"],
                            rule["message"],
                            rel_path,
                            lineno,
                            raw.strip(),
                        )
                    )
                    break
                else:
                    continue
                break

    # Invisible / zero-width / bidi / Unicode-tag characters
    invisible_hits: list[str] = []
    for m in _INVISIBLE_CHARS_RE.finditer(text):
        if m.start() == 0 and m.group(0) == "\ufeff":
            continue  # normal UTF-8 BOM
        invisible_hits.append(m.group(0))
        if len(invisible_hits) >= 12:
            break
    if invisible_hits:
        first_idx = next(
            (
                i for i, ch in enumerate(text)
                if (i != 0 or ch != "\ufeff") and _INVISIBLE_CHARS_RE.fullmatch(ch)
            ),
            0,
        )
        line_no = text.count("\n", 0, first_idx) + 1
        codes = ", ".join(f"U+{ord(ch):04X}" for ch in invisible_hits[:8])
        findings.append(
            _make_finding(
                "PROMPT_INVISIBLE_UNICODE",
                "high",
                "Zero-width/bidi/invisible Unicode control characters detected (hidden prompt-injection vector).",
                rel_path,
                line_no,
                f"{len(invisible_hits)}+ invisible chars: {codes}",
            )
        )

    # Hidden instructions inside HTML comments
    for m in _HTML_COMMENT_RE.finditer(text):
        body = m.group(1)
        if _HTML_COMMENT_SUSPICIOUS_RE.search(body):
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append(
                _make_finding(
                    "PROMPT_HIDDEN_HTML_COMMENT",
                    "medium",
                    "Suspicious directive-like text hidden inside an HTML comment.",
                    rel_path,
                    line_no,
                    m.group(0).replace("\n", " "),
                )
            )

    # Markdown hidden comment syntax [//]: # (...)
    for lineno, raw in enumerate(lines, 1):
        md_m = _MD_HIDDEN_COMMENT_RE.match(raw)
        if md_m and _HTML_COMMENT_SUSPICIOUS_RE.search(md_m.group(1)):
            findings.append(
                _make_finding(
                    "PROMPT_HIDDEN_HTML_COMMENT",
                    "medium",
                    "Suspicious directive-like text hidden inside a Markdown comment.",
                    rel_path,
                    lineno,
                    raw.strip(),
                )
            )

    # Encoded payload blobs
    for m in _BASE64_BLOB_RE.finditer(text):
        line_no = text.count("\n", 0, m.start()) + 1
        findings.append(
            _make_finding(
                "PROMPT_ENCODED_BLOB",
                "medium",
                "Long base64-like blob in agent instructions (possible obfuscated payload).",
                rel_path,
                line_no,
                m.group(0)[:80] + "...",
            )
        )
        break
    for m in _HEX_ESCAPE_RUN_RE.finditer(text):
        line_no = text.count("\n", 0, m.start()) + 1
        findings.append(
            _make_finding(
                "PROMPT_ENCODED_BLOB",
                "medium",
                "Long hex-escape run in agent instructions (possible obfuscated payload).",
                rel_path,
                line_no,
                m.group(0)[:80] + "...",
            )
        )
        break
    for m in _DATA_URI_RE.finditer(text):
        line_no = text.count("\n", 0, m.start()) + 1
        findings.append(
            _make_finding(
                "PROMPT_ENCODED_BLOB",
                "high",
                "Embedded `data:text/html;base64` URI in agent instructions.",
                rel_path,
                line_no,
                m.group(0)[:80] + "...",
            )
        )
        break

    # Deduplicate (rule_id, line) while preserving order, cap per file
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for f in findings:
        key = (f["rule_id"], f["line"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(f)
    return deduped[:40]


def _is_agent_instruction_path(rel_posix: str) -> bool:
    p = pathlib.PurePosixPath(rel_posix)
    name_low = p.name.lower()
    parts_low = [seg.lower() for seg in p.parts]
    if name_low in _EXACT_AGENT_FILES:
        return True
    if "copilot-instructions.md" == name_low and ".github" in parts_low:
        return True
    if ".cursor" in parts_low and "rules" in parts_low and p.suffix.lower() in (".mdc", ".md", ".txt"):
        return True
    if ".github" in parts_low and ("instructions" in parts_low or "prompts" in parts_low) and p.suffix.lower() in (".md", ".instructions.md"):
        return True
    if name_low.endswith(".instructions.md") or name_low.endswith(".mdc"):
        return True
    return False


def find_agent_instruction_files(repo_dir: pathlib.Path, max_depth: int = 5) -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    root_depth = len(repo_dir.resolve().parts)
    for root, dirs, files in os.walk(repo_dir):
        root_path = pathlib.Path(root)
        depth = len(root_path.resolve().parts) - root_depth
        dirs[:] = sorted(
            d for d in dirs
            if d not in _SKIP_DIRS and not d.startswith(".") or d in (".cursor", ".github")
        )
        if depth >= max_depth:
            dirs[:] = []
        for fname in sorted(files):
            full = root_path / fname
            try:
                rel = full.relative_to(repo_dir).as_posix()
            except ValueError:
                continue
            if _is_agent_instruction_path(rel):
                found.append(full)
    return found[:50]


def scan_agent_instruction_files(repo_dir: pathlib.Path) -> dict[str, Any]:
    """Scan all agent instruction files in a repository for malicious prompt injection."""
    files_scanned: list[str] = []
    findings: list[dict[str, Any]] = []
    for path in find_agent_instruction_files(repo_dir):
        try:
            if path.stat().st_size > 1_000_000:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = path.relative_to(repo_dir).as_posix()
        files_scanned.append(rel)
        findings.extend(scan_agent_instruction_text(text, rel))

    findings.sort(key=lambda f: (f.get("file", ""), f.get("line", 0), f.get("rule_id", "")))
    severity_counts: dict[str, int] = {}
    rule_counts: dict[str, int] = {}
    max_weight = 0
    max_sev = "none"
    for f in findings:
        sev = str(f.get("severity") or "low")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        rid = str(f.get("rule_id") or "")
        rule_counts[rid] = rule_counts.get(rid, 0) + 1
        w = SEVERITY_WEIGHTS.get(sev, 1)
        if w > max_weight:
            max_weight = w
            max_sev = sev

    if max_weight >= 3:
        verdict = "BLOCKED_MALICIOUS_AGENT_INSTRUCTIONS"
    elif max_weight == 2:
        verdict = "CAUTION_AGENT_INSTRUCTIONS_REVIEW"
    else:
        verdict = "SAFE_AGENT_INSTRUCTIONS"

    return {
        "files_scanned": files_scanned,
        "findings": findings,
        "severity_counts": severity_counts,
        "rule_counts": rule_counts,
        "highest_severity": max_sev,
        "verdict": verdict,
        "malicious": verdict == "BLOCKED_MALICIOUS_AGENT_INSTRUCTIONS",
    }


# Aliases for discoverability
scan_agent_instructions = scan_agent_instruction_files
scan_instruction_text = scan_agent_instruction_text
