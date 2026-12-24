"""
Pure-stdlib static configuration parsers for Container & IaC supply-chain
intelligence (OPP-13).

- Dockerfile: base image extraction, tag/digest pinning, remote ADD,
  curl|sh RCE, hardcoded ENV/ARG secrets, root user detection.
- docker-compose.yml: targeted stdlib YAML-subset service parser (zero PyYAML):
  image tags, privileged mode, docker.sock mounts, host network,
  dangerous capabilities, unconfined security_opt, hardcoded secrets.
- Terraform: `.terraform.lock.hcl` provider lockfile + `.tf`
  `required_providers` and `module` source/ref pinning checks.

Never downloads, executes, or evaluates any parsed content.
"""

from __future__ import annotations

import os
import pathlib
import re
from typing import Any

_SEVERITY_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

_SECRET_KEY_RE = re.compile(
    r"(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL|AUTH_KEY)",
    re.I,
)

_DOCKER_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    "dist", "build", "target", "coverage", ".terraform", ".next", ".idea",
}

_MUTABLE_REFS = {"main", "master", "head", "develop", "dev", "trunk", "latest"}


def _highest_severity(findings: list[dict[str, Any]]) -> str:
    best = "none"
    for f in findings:
        sev = str(f.get("severity") or "low")
        if _SEVERITY_ORDER.get(sev, 0) > _SEVERITY_ORDER.get(best, 0):
            best = sev
    return best


def _finding(
    rule_id: str,
    severity: str,
    message: str,
    file: str,
    line: int = 0,
    evidence: str = "",
    **extra: Any,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "rule_id": rule_id,
        "severity": severity,
        "message": message,
        "file": file,
        "line": line,
        "evidence": evidence[:240],
    }
    item.update(extra)
    return item


# ---------------------------------------------------------------------------
# Shared image reference helper
# ---------------------------------------------------------------------------

def parse_image_ref(ref: str) -> dict[str, Any]:
    """Split an OCI image reference into image name, tag, digest and pinning status."""
    raw = str(ref or "").strip().strip("\"'")
    digest = ""
    if "@" in raw:
        raw, digest = raw.split("@", 1)
    last_slash = raw.rfind("/")
    colon = raw.rfind(":")
    if colon > last_slash:
        name, tag = raw[:colon], raw[colon + 1:]
    else:
        name, tag = raw, ""
    dynamic_tag = "$" in tag
    pinned = bool(digest) or (bool(tag) and tag != "latest" and not dynamic_tag)
    return {
        "image": name,
        "tag": tag,
        "digest": digest,
        "pinned": pinned,
        "dynamic_tag": dynamic_tag,
    }


# ---------------------------------------------------------------------------
# Dockerfile parser
# ---------------------------------------------------------------------------

def _logical_dockerfile_lines(text: str) -> list[tuple[int, str]]:
    logical: list[tuple[int, str]] = []
    buf: list[str] = []
    start_line = 1
    for idx, raw in enumerate(text.splitlines(), 1):
        stripped = raw.rstrip()
        if not buf:
            start_line = idx
        if stripped.endswith("\\"):
            buf.append(stripped[:-1].strip())
            continue
        buf.append(raw.strip())
        logical.append((start_line, " ".join(part for part in buf if part).strip()))
        buf = []
    if buf:
        logical.append((start_line, " ".join(part for part in buf if part).strip()))
    return logical


def _dockerfile_env_secret(line: int, instr: str, rest: str, rel_path: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    pairs: list[tuple[str, str]] = []
    if "=" in rest:
        for m in re.finditer(
            r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|(\S+))", rest
        ):
            key = m.group(1)
            val = next((g for g in m.groups()[1:] if g is not None), "")
            pairs.append((key, val))
    else:
        tokens = rest.split(None, 1)
        if len(tokens) == 2:
            pairs.append((tokens[0], tokens[1].strip("\"'")))
    for key, val in pairs:
        if not _SECRET_KEY_RE.search(key):
            continue
        v = val.strip()
        if not v or v.startswith("$") or "${" in v or len(v) < 4:
            continue
        if v.startswith("<") and v.endswith(">"):
            continue
        findings.append(
            _finding(
                "DOCKERFILE_HARDCODED_SECRET",
                "high",
                f"Hardcoded secret-like build value for `{key}` in {instr} (redacted).",
                rel_path,
                line,
                f"{instr} {key}=***",
            )
        )
    return findings


def parse_dockerfile(text: str, rel_path: str = "Dockerfile") -> dict[str, Any]:
    """Statically parse a Dockerfile without executing it."""
    base_images: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    stage_aliases: set[str] = set()
    stages = 0
    final_user = ""

    for lineno, line in _logical_dockerfile_lines(text):
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        instr = parts[0].upper()
        rest = parts[1].strip() if len(parts) > 1 else ""

        if instr == "FROM":
            stages += 1
            rest = re.sub(r"^(?:--\S+\s+)+", "", rest).strip()
            tokens = rest.split()
            if not tokens:
                continue
            image_ref = tokens[0]
            alias = ""
            if len(tokens) >= 3 and tokens[1].lower() == "as":
                alias = tokens[2]
            if alias:
                stage_aliases.add(alias.lower())
            if image_ref.lower() in stage_aliases and image_ref.lower() != alias.lower():
                base_images.append(
                    {
                        "stage": stages,
                        "image": image_ref,
                        "tag": "",
                        "digest": "",
                        "pinned": True,
                        "alias": alias,
                        "from_stage": True,
                        "file": rel_path,
                        "line": lineno,
                    }
                )
                continue
            if image_ref.lower() == "scratch":
                base_images.append(
                    {
                        "stage": stages,
                        "image": "scratch",
                        "tag": "",
                        "digest": "",
                        "pinned": True,
                        "alias": alias,
                        "from_stage": False,
                        "file": rel_path,
                        "line": lineno,
                    }
                )
                continue
            parsed = parse_image_ref(image_ref)
            entry = {
                "stage": stages,
                "image": parsed["image"],
                "tag": parsed["tag"] or "latest",
                "digest": parsed["digest"],
                "pinned": parsed["pinned"],
                "alias": alias,
                "from_stage": False,
                "file": rel_path,
                "line": lineno,
            }
            base_images.append(entry)
            if parsed["dynamic_tag"]:
                findings.append(
                    _finding(
                        "DOCKERFILE_DYNAMIC_BASE_TAG",
                        "medium",
                        f"Base image `{parsed['image']}` uses a dynamic build-arg tag `{parsed['tag']}`.",
                        rel_path,
                        lineno,
                        f"FROM {image_ref}",
                    )
                )
            elif not parsed["tag"] or parsed["tag"] == "latest":
                findings.append(
                    _finding(
                        "DOCKERFILE_LATEST_OR_MISSING_TAG",
                        "medium",
                        f"Base image `{parsed['image']}` is unpinned (`latest` or missing tag).",
                        rel_path,
                        lineno,
                        f"FROM {image_ref}",
                    )
                )
            elif not parsed["digest"]:
                findings.append(
                    _finding(
                        "DOCKERFILE_TAG_NOT_DIGEST_PINNED",
                        "low",
                        f"Base image `{parsed['image']}:{parsed['tag']}` is tag-pinned but not digest-pinned.",
                        rel_path,
                        lineno,
                        f"FROM {image_ref}",
                    )
                )

        elif instr == "ADD":
            if re.search(r"(?:https?://|git@|ssh://)", rest, re.I):
                findings.append(
                    _finding(
                        "DOCKERFILE_ADD_REMOTE_URL",
                        "medium",
                        "ADD fetches a remote URL/archive (prefer COPY with checksum verification).",
                        rel_path,
                        lineno,
                        line,
                    )
                )

        elif instr == "RUN":
            if re.search(r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|k)?sh\b", rest, re.I):
                findings.append(
                    _finding(
                        "DOCKERFILE_CURL_PIPE_SHELL",
                        "high",
                        "RUN pipes a remote download directly into a shell interpreter.",
                        rel_path,
                        lineno,
                        line,
                    )
                )
            if re.search(r"\bbase64\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", rest, re.I):
                findings.append(
                    _finding(
                        "DOCKERFILE_ENCODED_SHELL_EXEC",
                        "high",
                        "RUN decodes base64 content directly into a shell interpreter.",
                        rel_path,
                        lineno,
                        line,
                    )
                )

        elif instr in ("ENV", "ARG"):
            findings.extend(_dockerfile_env_secret(lineno, instr, rest, rel_path))

        elif instr == "USER":
            final_user = rest.split(":", 1)[0].strip()

    if stages > 0 and (not final_user or final_user.lower() == "root" or final_user == "0"):
        findings.append(
            _finding(
                "DOCKERFILE_RUNS_AS_ROOT",
                "medium",
                "Final container stage does not switch to a non-root USER.",
                rel_path,
                0,
                f"USER {final_user}" if final_user else "no USER instruction (defaults to root)",
            )
        )

    return {
        "file": rel_path,
        "stages": stages,
        "base_images": base_images,
        "final_user": final_user or "root",
        "findings": findings,
        "highest_severity": _highest_severity(findings),
    }


def parse_dockerfile_file(path: pathlib.Path, rel_path: str | None = None) -> dict[str, Any]:
    rel = rel_path or path.name
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return {"file": rel, "stages": 0, "base_images": [], "final_user": "", "findings": [], "highest_severity": "none"}
    return parse_dockerfile(text, rel)


# ---------------------------------------------------------------------------
# docker-compose.yml parser (stdlib YAML subset)
# ---------------------------------------------------------------------------

def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    out: list[str] = []
    for i, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1].isspace():
                break
        out.append(ch)
    return "".join(out).rstrip()


def _unquote_scalar(val: str) -> str:
    v = val.strip()
    if len(v) >= 2 and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'")):
        return v[1:-1]
    return v


def _parse_inline_list(val: str) -> list[str]:
    inner = val.strip()[1:-1]
    items: list[str] = []
    buf: list[str] = []
    in_s = False
    in_d = False
    for ch in inner:
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        if ch == "," and not in_s and not in_d:
            items.append(_unquote_scalar("".join(buf)))
            buf = []
            continue
        buf.append(ch)
    if "".join(buf).strip():
        items.append(_unquote_scalar("".join(buf)))
    return [i for i in items if i]


def parse_docker_compose(text: str, rel_path: str = "docker-compose.yml") -> dict[str, Any]:
    """Parse the `services:` block of a docker-compose file using a small stdlib YAML subset."""
    lines: list[tuple[int, int, str]] = []
    for idx, raw in enumerate(text.splitlines(), 1):
        expanded = raw.replace("\t", "  ")
        cleaned = _strip_yaml_comment(expanded)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((idx, indent, cleaned.strip()))

    services_indent: int | None = None
    start_i = 0
    for i, (_idx, indent, content) in enumerate(lines):
        if content == "services:" or content.startswith("services: "):
            services_indent = indent
            start_i = i + 1
            break
    if services_indent is None:
        return {
            "file": rel_path,
            "parsed": False,
            "services": [],
            "findings": [],
            "highest_severity": "none",
        }

    raw_services: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    service_indent: int | None = None
    key_indent: int | None = None
    active_key: str | None = None

    for idx, indent, content in lines[start_i:]:
        if indent <= services_indent:
            break
        if content.startswith("- "):
            if current is not None and active_key in ("volumes", "cap_add", "security_opt", "environment", "ports"):
                item = _unquote_scalar(content[2:].strip())
                if active_key == "environment" and "=" not in item and ":" in content[2:]:
                    k, _, v = content[2:].partition(":")
                    current["environment"].append(f"{k.strip().strip(chr(39) + chr(34))}={_unquote_scalar(v.strip())}")
                elif active_key == "environment" and ":" in item and "=" not in item:
                    k, _, v = item.partition(":")
                    current["environment"].append(f"{k.strip()}={_unquote_scalar(v.strip())}")
                else:
                    current.setdefault(active_key, []).append(item)
            continue

        if service_indent is None or indent == service_indent:
            if ":" not in content:
                continue
            name, _, trailing = content.partition(":")
            name = _unquote_scalar(name)
            if not name:
                continue
            if current is not None:
                raw_services.append(current)
            current = {
                "service": name,
                "image": "",
                "build": False,
                "privileged": False,
                "network_mode": "",
                "pid": "",
                "user": "",
                "volumes": [],
                "cap_add": [],
                "security_opt": [],
                "environment": [],
                "line": idx,
            }
            service_indent = indent
            key_indent = None
            active_key = None
            continue

        if current is None:
            continue
        if key_indent is None:
            key_indent = indent
        if indent >= key_indent:
            if indent == key_indent and ":" in content and not content.startswith("-"):
                key, _, val = content.partition(":")
                key = _unquote_scalar(key)
                val = val.strip()
                active_key = key
                if key == "image":
                    current["image"] = _unquote_scalar(val)
                elif key == "build":
                    current["build"] = True
                elif key == "privileged":
                    current["privileged"] = _unquote_scalar(val).lower() in ("true", "yes", "on", "1")
                elif key in ("network_mode", "pid", "user"):
                    current[key] = _unquote_scalar(val)
                elif key in ("volumes", "cap_add", "security_opt", "environment", "ports"):
                    if val.startswith("[") and val.endswith("]"):
                        inline = _parse_inline_list(val)
                        if key == "environment":
                            for item in inline:
                                if "=" in item:
                                    current["environment"].append(item)
                                elif ":" in item:
                                    k, _, v = item.partition(":")
                                    current["environment"].append(f"{k.strip()}={_unquote_scalar(v)}")
                        else:
                            current.setdefault(key, []).extend(inline)
                continue
            if indent > key_indent and active_key in ("volumes", "cap_add", "security_opt", "environment", "ports"):
                if ":" in content and "=" not in content and active_key == "environment":
                    k, _, v = content.partition(":")
                    current["environment"].append(f"{k.strip().strip(chr(39) + chr(34))}={_unquote_scalar(v.strip())}")
                elif "=" in content and active_key == "environment":
                    current["environment"].append(_unquote_scalar(content))
                continue

    if current is not None:
        raw_services.append(current)

    services_out: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for svc in raw_services:
        name = svc["service"]
        svc_line = int(svc.get("line") or 0)
        image = str(svc.get("image") or "")
        parsed_ref = parse_image_ref(image) if image else {"image": "", "tag": "", "digest": "", "pinned": False, "dynamic_tag": False}
        if image and not parsed_ref["tag"] and not parsed_ref["digest"]:
            findings.append(
                _finding(
                    "COMPOSE_LATEST_OR_MISSING_TAG",
                    "medium",
                    f"Service `{name}` image `{image}` has no explicit tag (defaults to latest).",
                    rel_path,
                    svc_line,
                    image,
                    service=name,
                )
            )
        elif image and parsed_ref["tag"] == "latest":
            findings.append(
                _finding(
                    "COMPOSE_LATEST_OR_MISSING_TAG",
                    "medium",
                    f"Service `{name}` image `{image}` uses the mutable `latest` tag.",
                    rel_path,
                    svc_line,
                    image,
                    service=name,
                )
            )
        if svc.get("privileged"):
            findings.append(
                _finding(
                    "COMPOSE_PRIVILEGED_CONTAINER",
                    "high",
                    f"Service `{name}` runs with `privileged: true` (host-level container escape risk).",
                    rel_path,
                    svc_line,
                    "privileged: true",
                    service=name,
                )
            )
        network_mode = str(svc.get("network_mode") or "").lower()
        if network_mode == "host":
            findings.append(
                _finding(
                    "COMPOSE_HOST_NETWORK_MODE",
                    "high",
                    f"Service `{name}` uses `network_mode: host`.",
                    rel_path,
                    svc_line,
                    "network_mode: host",
                    service=name,
                )
            )
        if str(svc.get("pid") or "").lower() == "host":
            findings.append(
                _finding(
                    "COMPOSE_HOST_PID_NAMESPACE",
                    "medium",
                    f"Service `{name}` shares the host PID namespace.",
                    rel_path,
                    svc_line,
                    "pid: host",
                    service=name,
                )
            )
        if str(svc.get("user") or "").strip().lower() in ("root", "0", "0:0"):
            findings.append(
                _finding(
                    "COMPOSE_ROOT_USER",
                    "medium",
                    f"Service `{name}` explicitly runs as root.",
                    rel_path,
                    svc_line,
                    f"user: {svc.get('user')}",
                    service=name,
                )
            )
        for vol in svc.get("volumes") or []:
            if "docker.sock" in str(vol).lower():
                findings.append(
                    _finding(
                        "COMPOSE_DOCKER_SOCKET_MOUNT",
                        "high",
                        f"Service `{name}` mounts the Docker daemon socket (host takeover risk).",
                        rel_path,
                        svc_line,
                        str(vol),
                        service=name,
                    )
                )
        for cap in svc.get("cap_add") or []:
            if str(cap).strip().upper() in ("ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "MKNOD"):
                findings.append(
                    _finding(
                        "COMPOSE_DANGEROUS_CAPABILITY",
                        "high",
                        f"Service `{name}` adds dangerous Linux capability `{cap}`.",
                        rel_path,
                        svc_line,
                        f"cap_add: {cap}",
                        service=name,
                    )
                )
        for opt in svc.get("security_opt") or []:
            low = str(opt).lower()
            if "seccomp:unconfined" in low or "apparmor:unconfined" in low or "label:disable" in low or "no-new-privileges:false" in low:
                findings.append(
                    _finding(
                        "COMPOSE_UNCONFINED_SECURITY",
                        "high",
                        f"Service `{name}` disables a container security boundary via `{opt}`.",
                        rel_path,
                        svc_line,
                        f"security_opt: {opt}",
                        service=name,
                    )
                )
        for env_item in svc.get("environment") or []:
            if "=" not in str(env_item):
                continue
            k, _, v = str(env_item).partition("=")
            v = v.strip()
            if not _SECRET_KEY_RE.search(k):
                continue
            if not v or v.startswith("$") or "${" in v or len(v) < 4:
                continue
            if v.startswith("<") and v.endswith(">"):
                continue
            findings.append(
                _finding(
                    "COMPOSE_HARDCODED_SECRET",
                    "high",
                    f"Service `{name}` sets hardcoded secret-like environment variable `{k.strip()}` (redacted).",
                    rel_path,
                    svc_line,
                    f"environment: {k.strip()}=***",
                    service=name,
                )
            )

        services_out.append(
            {
                "service": name,
                "image": parsed_ref["image"],
                "tag": parsed_ref["tag"],
                "digest": parsed_ref["digest"],
                "pinned": parsed_ref["pinned"],
                "has_build": bool(svc.get("build")),
                "privileged": bool(svc.get("privileged")),
                "network_mode": str(svc.get("network_mode") or ""),
                "user": str(svc.get("user") or ""),
                "line": svc_line,
                "file": rel_path,
            }
        )

    return {
        "file": rel_path,
        "parsed": True,
        "services": services_out,
        "findings": findings,
        "highest_severity": _highest_severity(findings),
    }


def parse_docker_compose_file(path: pathlib.Path, rel_path: str | None = None) -> dict[str, Any]:
    rel = rel_path or path.name
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return {"file": rel, "parsed": False, "services": [], "findings": [], "highest_severity": "none"}
    return parse_docker_compose(text, rel)


# ---------------------------------------------------------------------------
# Terraform .terraform.lock.hcl / .tf parser
# ---------------------------------------------------------------------------

def _find_matching_brace(text: str, open_brace_index: int) -> int:
    depth = 0
    in_str = False
    i = open_brace_index
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return -1


def _parse_terraform_address(address: str) -> dict[str, str]:
    addr = address.strip()
    parts = [p for p in addr.split("/") if p]
    if len(parts) >= 3:
        host, namespace, ptype = parts[0], parts[-2], parts[-1]
    elif len(parts) == 2:
        host, namespace, ptype = "registry.terraform.io", parts[0], parts[1]
    else:
        host, namespace, ptype = "registry.terraform.io", "hashicorp", addr or "unknown"
    return {"hostname": host, "namespace": namespace, "type": ptype}


def parse_terraform_lockfile(
    text: str, rel_path: str = ".terraform.lock.hcl"
) -> dict[str, Any]:
    """Parse `.terraform.lock.hcl` provider lock blocks with zero external HCL libs."""
    providers: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for match in re.finditer(r'(?m)^\s*provider\s+"([^"]+)"\s*\{', text):
        address = match.group(1).strip()
        open_idx = text.find("{", match.start())
        end_idx = _find_matching_brace(text, open_idx)
        if end_idx == -1:
            continue
        body = text[open_idx + 1:end_idx]
        line_no = text.count("\n", 0, match.start()) + 1

        ver_m = re.search(r'(?m)^\s*version\s*=\s*"([^"]*)"', body)
        constraint_m = re.search(r'(?m)^\s*constraints\s*=\s*"([^"]*)"', body)
        hashes_block = ""
        hash_open = re.search(r"hashes\s*=\s*\[", body)
        if hash_open:
            close = body.find("]", hash_open.end())
            hashes_block = body[hash_open.end(): close if close != -1 else len(body)]
        hashes_count = len(re.findall(r'"[^"]+"', hashes_block))

        addr_parts = _parse_terraform_address(address)
        namespace = addr_parts["namespace"]
        version = ver_m.group(1).strip() if ver_m else ""
        constraints = constraint_m.group(1).strip() if constraint_m else ""
        license_guess = "MPL-2.0" if namespace.lower() == "hashicorp" else ""

        providers.append(
            {
                "address": address,
                "hostname": addr_parts["hostname"],
                "namespace": namespace,
                "type": addr_parts["type"],
                "name": addr_parts["type"],
                "version": version,
                "constraints": constraints,
                "hashes_count": hashes_count,
                "license": license_guess,
                "locked": True,
                "file": rel_path,
                "line": line_no,
            }
        )

        if not version:
            findings.append(
                _finding(
                    "TERRAFORM_LOCK_PROVIDER_NO_VERSION",
                    "medium",
                    f"Locked provider `{address}` has no pinned `version`.",
                    rel_path,
                    line_no,
                    address,
                )
            )
        if hashes_count == 0:
            findings.append(
                _finding(
                    "TERRAFORM_LOCK_PROVIDER_NO_HASHES",
                    "medium",
                    f"Locked provider `{address}` has no integrity hashes.",
                    rel_path,
                    line_no,
                    address,
                )
            )
        if namespace.lower() != "hashicorp":
            findings.append(
                _finding(
                    "TERRAFORM_PROVIDER_THIRD_PARTY_REVIEW",
                    "low",
                    f"Third-party Terraform provider `{address}`: license is not pre-verified (not a HashiCorp MPL-2.0 provider).",
                    rel_path,
                    line_no,
                    address,
                )
            )
        if constraints and re.search(r"(^|\s)>=", constraints) and not re.search(r"<|~>", constraints):
            findings.append(
                _finding(
                    "TERRAFORM_PROVIDER_UNBOUNDED_CONSTRAINT",
                    "low",
                    f"Provider `{address}` constraint `{constraints}` has no upper bound.",
                    rel_path,
                    line_no,
                    constraints,
                )
            )

    return {
        "file": rel_path,
        "providers": providers,
        "findings": findings,
        "highest_severity": _highest_severity(findings),
    }


def _extract_required_providers_from_tf(text: str, rel_path: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    providers: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for rp_match in re.finditer(r"\brequired_providers\s*\{", text):
        open_idx = rp_match.end() - 1
        end_idx = _find_matching_brace(text, open_idx)
        if end_idx == -1:
            continue
        inner = text[open_idx + 1:end_idx]
        base_line = text.count("\n", 0, open_idx) + 1
        for m in re.finditer(r"(?m)^[ \t]*([A-Za-z0-9_-]+)\s*=\s*", inner):
            local_name = m.group(1)
            pos = m.end()
            if local_name in ("source", "version"):
                continue
            line_no = base_line + inner.count("\n", 0, m.start())
            source = f"hashicorp/{local_name}"
            version = ""
            if pos < len(inner) and inner[pos] == '"':
                end_q = inner.find('"', pos + 1)
                if end_q != -1:
                    version = inner[pos + 1:end_q].strip()
            elif pos < len(inner) and inner[pos] == "{":
                obj_end = _find_matching_brace(inner, pos)
                obj_body = inner[pos + 1:obj_end] if obj_end != -1 else ""
                src_m = re.search(r'\bsource\s*=\s*"([^"]*)"', obj_body)
                ver_m = re.search(r'\bversion\s*=\s*"([^"]*)"', obj_body)
                if src_m:
                    source = src_m.group(1).strip()
                if ver_m:
                    version = ver_m.group(1).strip()
            providers.append(
                {
                    "name": local_name,
                    "source": source,
                    "version_constraint": version,
                    "file": rel_path,
                    "line": line_no,
                }
            )
            if not version:
                findings.append(
                    _finding(
                        "TERRAFORM_PROVIDER_UNPINNED_VERSION",
                        "medium",
                        f"`required_providers` entry `{local_name}` has no version constraint.",
                        rel_path,
                        line_no,
                        local_name,
                    )
                )
            elif re.search(r"(^|\s)>=", version) and not re.search(r"<|~>", version):
                findings.append(
                    _finding(
                        "TERRAFORM_PROVIDER_UNBOUNDED_CONSTRAINT",
                        "low",
                        f"Provider `{local_name}` constraint `{version}` has no upper bound.",
                        rel_path,
                        line_no,
                        version,
                    )
                )
    return providers, findings


def _extract_modules_from_tf(text: str, rel_path: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    modules: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for match in re.finditer(r'(?m)^\s*module\s+"([^"]+)"\s*\{', text):
        name = match.group(1)
        open_idx = text.find("{", match.start())
        end_idx = _find_matching_brace(text, open_idx)
        if end_idx == -1:
            continue
        body = text[open_idx + 1:end_idx]
        line_no = text.count("\n", 0, match.start()) + 1
        src_m = re.search(r'\bsource\s*=\s*"([^"]*)"', body)
        ver_m = re.search(r'\bversion\s*=\s*"([^"]*)"', body)
        source = src_m.group(1).strip() if src_m else ""
        version = ver_m.group(1).strip() if ver_m else ""
        kind = "unknown"
        ref = ""
        if source.startswith(("./", "../", "/")):
            kind = "local"
        elif re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+$", source) or re.match(
            r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+$", source
        ):
            kind = "registry"
        elif any(tok in source for tok in ("://", "git::", "github.com/", "git@", "s3::", "gcs::", "hg::")):
            kind = "git_or_remote"
            ref_m = re.search(r"[?&]ref=([^&]+)", source)
            ref = ref_m.group(1) if ref_m else ""
        elif source:
            kind = "other"

        modules.append(
            {
                "name": name,
                "source": source,
                "version": version,
                "kind": kind,
                "ref": ref,
                "file": rel_path,
                "line": line_no,
            }
        )

        if kind == "registry" and not version:
            findings.append(
                _finding(
                    "TERRAFORM_MODULE_UNPINNED_VERSION",
                    "medium",
                    f"Registry module `{name}` ({source}) has no pinned version.",
                    rel_path,
                    line_no,
                    source,
                    module=name,
                )
            )
        elif kind == "git_or_remote":
            if not ref:
                findings.append(
                    _finding(
                        "TERRAFORM_MODULE_GIT_UNPINNED",
                        "medium",
                        f"Module `{name}` fetches remote source `{source}` without a `?ref=` commit/tag pin.",
                        rel_path,
                        line_no,
                        source,
                        module=name,
                    )
                )
            elif ref.lower() in _MUTABLE_REFS:
                findings.append(
                    _finding(
                        "TERRAFORM_MODULE_GIT_MUTABLE_REF",
                        "medium",
                        f"Module `{name}` pins remote source to mutable ref `{ref}`.",
                        rel_path,
                        line_no,
                        source,
                        module=name,
                    )
                )
        elif kind == "registry" and version and re.search(r"(^|\s)>=", version) and not re.search(r"<|~>", version):
            findings.append(
                _finding(
                    "TERRAFORM_MODULE_UNBOUNDED_CONSTRAINT",
                    "low",
                    f"Module `{name}` constraint `{version}` has no upper bound.",
                    rel_path,
                    line_no,
                    version,
                    module=name,
                )
            )
    return modules, findings


def scan_terraform_directory(repo_dir: pathlib.Path) -> dict[str, Any]:
    """Parse root `.terraform.lock.hcl` plus root `*.tf` files."""
    lock_path = repo_dir / ".terraform.lock.hcl"
    lock_result: dict[str, Any] | None = None
    all_findings: list[dict[str, Any]] = []
    if lock_path.is_file():
        try:
            lock_result = parse_terraform_lockfile(
                lock_path.read_text(encoding="utf-8", errors="ignore"), lock_path.name
            )
            all_findings.extend(lock_result["findings"])
        except OSError:
            lock_result = None

    tf_files = sorted(
        p for p in repo_dir.iterdir()
        if p.is_file() and p.name.endswith(".tf") and p.stat().st_size <= 300_000
    )[:25]
    required_providers: list[dict[str, Any]] = []
    modules: list[dict[str, Any]] = []
    tf_scanned: list[str] = []
    for tf in tf_files:
        try:
            text = tf.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        tf_scanned.append(tf.name)
        rp, rp_findings = _extract_required_providers_from_tf(text, tf.name)
        mods, mod_findings = _extract_modules_from_tf(text, tf.name)
        required_providers.extend(rp)
        modules.extend(mods)
        all_findings.extend(rp_findings)
        all_findings.extend(mod_findings)

    locked_providers = list(lock_result["providers"]) if lock_result else []
    known_addresses = {str(p.get("address") or "").lower() for p in locked_providers}
    providers: list[dict[str, Any]] = list(locked_providers)
    for rp in required_providers:
        src = rp["source"]
        full_addr = src if "/" in src and src.count("/") >= 2 else f"registry.terraform.io/{src}"
        if full_addr.lower() not in known_addresses:
            inferred_lic = "MPL-2.0" if full_addr.lower().startswith("registry.terraform.io/hashicorp/") or src.lower().startswith("hashicorp/") else ""
            providers.append(
                {
                    "address": full_addr,
                    "hostname": "registry.terraform.io",
                    "namespace": _parse_terraform_address(full_addr)["namespace"],
                    "type": _parse_terraform_address(full_addr)["type"],
                    "name": rp["name"],
                    "version": "",
                    "constraints": rp.get("version_constraint", ""),
                    "hashes_count": 0,
                    "license": inferred_lic,
                    "locked": False,
                    "file": rp["file"],
                    "line": rp["line"],
                }
            )
            if lock_result is not None or tf_scanned:
                all_findings.append(
                    _finding(
                        "TERRAFORM_PROVIDER_NOT_LOCKED",
                        "medium",
                        f"Provider `{full_addr}` is declared in `{rp['file']}` but missing from `.terraform.lock.hcl`.",
                        rp["file"],
                        rp["line"],
                        full_addr,
                    )
                )

    all_findings.sort(key=lambda f: (f.get("file", ""), f.get("line", 0), f.get("rule_id", "")))
    return {
        "lockfile": lock_result,
        "tf_files_scanned": tf_scanned,
        "required_providers": required_providers,
        "providers": providers,
        "modules": modules,
        "findings": all_findings,
        "highest_severity": _highest_severity(all_findings),
    }


# ---------------------------------------------------------------------------
# Repository-level infra scan
# ---------------------------------------------------------------------------

def _walk_limited(
    repo_dir: pathlib.Path, max_depth: int = 3
) -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    root_depth = len(repo_dir.resolve().parts)
    for root, dirs, files in os.walk(repo_dir):
        root_path = pathlib.Path(root)
        depth = len(root_path.resolve().parts) - root_depth
        dirs[:] = sorted(
            d for d in dirs
            if d not in _DOCKER_SKIP_DIRS and not d.startswith(".") and depth < max_depth
        )
        for fname in sorted(files):
            found.append(root_path / fname)
    return found


def scan_infra_configs(repo_dir: pathlib.Path) -> dict[str, Any]:
    """Scan a repository for Dockerfiles, compose files, and Terraform configs."""
    dockerfiles_out: list[dict[str, Any]] = []
    compose_out: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    container_images: list[dict[str, Any]] = []

    all_files = _walk_limited(repo_dir, max_depth=3)
    docker_files = [
        p for p in all_files
        if p.name.lower() == "dockerfile"
        or p.name.lower().startswith("dockerfile.")
        or p.name.lower().endswith(".dockerfile")
    ][:15]
    compose_files = [
        p for p in all_files
        if re.match(r"^(?:docker-)?compose(?:[.-][A-Za-z0-9_-]+)?\.ya?ml$", p.name, re.I)
    ][:10]

    for p in docker_files:
        rel = p.relative_to(repo_dir).as_posix()
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        res = parse_dockerfile(text, rel)
        dockerfiles_out.append(res)
        findings.extend(res["findings"])
        for bi in res["base_images"]:
            if bi.get("from_stage") or bi.get("image") in ("", "scratch"):
                continue
            container_images.append(
                {
                    "ecosystem": "container",
                    "package": bi["image"],
                    "version": bi.get("digest") or bi.get("tag") or "",
                    "license": "",
                    "source": rel,
                    "pinned": bool(bi.get("pinned")),
                    "kind": "dockerfile_base_image",
                }
            )

    for p in compose_files:
        rel = p.relative_to(repo_dir).as_posix()
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        res = parse_docker_compose(text, rel)
        compose_out.append(res)
        findings.extend(res["findings"])
        for svc in res["services"]:
            img = svc.get("image") or ""
            if not img:
                continue
            container_images.append(
                {
                    "ecosystem": "container",
                    "package": img,
                    "version": svc.get("digest") or svc.get("tag") or "",
                    "license": "",
                    "source": rel,
                    "pinned": bool(svc.get("pinned")),
                    "kind": "compose_service_image",
                    "service": svc.get("service", ""),
                }
            )

    terraform = scan_terraform_directory(repo_dir)
    findings.extend(terraform["findings"])

    findings.sort(key=lambda f: (f.get("file", ""), f.get("line", 0), f.get("rule_id", "")))
    seen_img: set[tuple[str, str, str]] = set()
    dedup_images: list[dict[str, Any]] = []
    for img in container_images:
        key = (str(img.get("package")), str(img.get("version")), str(img.get("source")))
        if key in seen_img:
            continue
        seen_img.add(key)
        dedup_images.append(img)

    return {
        "dockerfiles": dockerfiles_out,
        "compose_files": compose_out,
        "terraform": terraform,
        "findings": findings,
        "container_images": dedup_images,
        "terraform_providers": terraform["providers"],
        "terraform_modules": terraform["modules"],
        "highest_severity": _highest_severity(findings),
    }
