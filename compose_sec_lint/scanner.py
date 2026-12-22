"""Zero-dependency security linter for Dockerfile and docker-compose.yml files."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SEVERITY_PENALTY = {"high": 30, "medium": 12, "low": 4}
SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3}

SECRET_KEY_RE = re.compile(
    r"(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY)\s*[=:]\s*([^\s\"'${}]+)",
    re.I,
)
PORT_MAP_RE = re.compile(r"^\s*-\s*[\"']?([^\"'#\n]+)[\"']?", re.I)
DOCKER_SOCK_RE = re.compile(r"/var/run/docker\.sock", re.I)
PIPE_SHELL_RE = re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(sh|bash|zsh)\b", re.I)
BIND_ALL_RE = re.compile(r"(?:--host(?:[= ]+|[\"']?\s*,\s*[\"']?)0\.0\.0\.0|HOST[=:]\s*0\.0\.0\.0|0\.0\.0\.0:\d{2,5})", re.I)

HARDENED_COMPOSE_TEMPLATE = """services:
  app:
    image: ghcr.io/org/app:1.0.0 # Pin an immutable version tag or @sha256 digest
    user: "10001:10001" # Non-root UID:GID
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    ports:
      - "127.0.0.1:8080:8080" # Loopback only; terminate TLS at reverse proxy
    env_file:
      - .env # Keep secrets outside compose YAML
    healthcheck:
      test: ["CMD-SHELL", "wget -qO- http://127.0.0.1:8080/health || exit 1"]
      interval: 30s
      timeout: 5s
      retries: 3
    restart: unless-stopped
"""


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    line: int
    snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FileAudit:
    path: str
    kind: str
    score: int
    verdict: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def max_severity(self) -> str:
        top = 0
        lbl = "none"
        for f in self.findings:
            r = SEVERITY_RANK.get(f.severity, 0)
            if r > top:
                top = r
                lbl = f.severity
        return lbl

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["max_severity"] = self.max_severity
        return d


def _finalize(path: str, kind: str, findings: list[Finding]) -> FileAudit:
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
    score = max(0, min(100, 100 - penalty))
    has_high = any(f.severity == "high" for f in findings)
    verdict = "FAIL" if has_high or score < 55 else ("WARN" if findings else "PASS")
    return FileAudit(path=path, kind=kind, score=score, verdict=verdict, findings=findings)


def audit_dockerfile(text: str, *, path: str = "Dockerfile") -> FileAudit:
    """Audit a Dockerfile for common self-hosted AI/service security issues."""
    lines = text.splitlines()
    findings: list[Finding] = []
    has_user = False
    last_user_is_root = False
    has_healthcheck = False
    has_from = False

    for idx, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        upper = line.upper()

        if upper.startswith("FROM "):
            has_from = True
            has_user = False
            last_user_is_root = False
            image = line.split()[1]
            if ":latest" in image.lower() or (":" not in image.split("/")[-1] and "@" not in image and image.lower() != "scratch"):
                findings.append(Finding("CSL001", "medium", "supply-chain", f"Unpinned base image `{image}` — pin a version tag or @sha256 digest.", idx, line[:90]))

        elif upper.startswith("USER "):
            has_user = True
            usr = line.split(None, 1)[1].strip().split(":")[0].lower()
            last_user_is_root = usr in {"root", "0"}

        elif upper.startswith("HEALTHCHECK "):
            has_healthcheck = True

        elif upper.startswith("ENV ") or upper.startswith("ARG "):
            if SECRET_KEY_RE.search(line):
                findings.append(Finding("CSL004", "high", "secrets", "Hardcoded secret or token detected in ENV/ARG instruction.", idx, line.split("=")[0][:70] + "=[REDACTED]"))
            if BIND_ALL_RE.search(line):
                findings.append(Finding("CSL005", "medium", "network", "Default host binds to 0.0.0.0 — prefer 127.0.0.1 unless intentionally exposed behind auth/TLS.", idx, line[:90]))

        elif upper.startswith(("CMD ", "ENTRYPOINT ")):
            if BIND_ALL_RE.search(line):
                findings.append(Finding("CSL005", "medium", "network", "Process binds to 0.0.0.0 explicitly — confirm auth token or loopback reverse proxy.", idx, line[:90]))

        elif upper.startswith("RUN "):
            if PIPE_SHELL_RE.search(line):
                findings.append(Finding("CSL006", "high", "supply-chain", "Pipes remote script directly into a shell during image build.", idx, line[:90]))
            if "chmod 777" in line.lower():
                findings.append(Finding("CSL007", "medium", "permissions", "World-writable chmod 777 permission detected.", idx, line[:90]))

        elif upper.startswith("ADD ") and re.search(r"https?://", line, re.I):
            findings.append(Finding("CSL008", "medium", "supply-chain", "ADD fetches remote URL without checksum verification — use curl/verify or pinned COPY.", idx, line[:90]))

    if has_from and (not has_user or last_user_is_root):
        findings.append(Finding("CSL002", "high", "privilege", "Container runs as root (missing non-root USER instruction in final stage).", 1))
    if has_from and not has_healthcheck:
        findings.append(Finding("CSL003", "low", "reliability", "Missing HEALTHCHECK instruction.", 1))

    return _finalize(path, "dockerfile", findings)


def audit_compose(text: str, *, path: str = "docker-compose.yml") -> FileAudit:
    """Audit a Docker Compose YAML file deterministically without PyYAML."""
    lines = text.splitlines()
    findings: list[Finding] = []
    in_services = False
    services_indent: int | None = None
    svc_indent: int | None = None
    current_svc = ""
    svc_state: dict[str, dict[str, Any]] = {}
    section = ""
    section_indent = 0

    def _ensure(svc: str, start_line: int) -> dict[str, Any]:
        return svc_state.setdefault(
            svc,
            {"line": start_line, "has_user": False, "user_root": False, "has_read_only": False, "has_no_new_priv": False},
        )

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))

        if re.match(r"^services\s*:", stripped):
            in_services = True
            services_indent = indent
            svc_indent = None
            current_svc = ""
            continue

        if not in_services:
            continue

        if services_indent is not None and indent <= services_indent and not stripped.startswith("-"):
            in_services = False
            continue

        if svc_indent is None and stripped.endswith(":") and not stripped.startswith("-"):
            svc_indent = indent
        if svc_indent is not None and indent == svc_indent and stripped.endswith(":") and not stripped.startswith("-"):
            current_svc = stripped[:-1].strip()
            _ensure(current_svc, idx)
            section = ""
            continue

        if not current_svc:
            continue

        st = _ensure(current_svc, idx)
        if not stripped.startswith("-") and ":" in stripped:
            key, val = stripped.split(":", 1)
            k = key.strip()
            v = val.split("#", 1)[0].strip().strip("\"'")
            if k in {"ports", "volumes", "environment", "cap_add", "security_opt", "command"}:
                section = k
                section_indent = indent
                if k == "command" and BIND_ALL_RE.search(v):
                    findings.append(Finding("CSL107", "medium", "network", f"[{current_svc}] command binds to 0.0.0.0 — prefer 127.0.0.1 behind auth.", idx, stripped[:90]))
                continue
            elif indent <= section_indent:
                section = ""

            if k == "privileged" and v.lower() == "true":
                findings.append(Finding("CSL101", "high", "privilege", f"[{current_svc}] `privileged: true` grants near-host root access.", idx, stripped[:90]))
            elif k == "network_mode" and v.lower() == "host":
                findings.append(Finding("CSL102", "high", "network", f"[{current_svc}] `network_mode: host` removes network isolation.", idx, stripped[:90]))
            elif k == "image":
                if ":latest" in v.lower() or (v and ":" not in v.split("/")[-1] and "@" not in v and "$" not in v):
                    findings.append(Finding("CSL103", "medium", "supply-chain", f"[{current_svc}] Unpinned image `{v}` — pin a tag or digest.", idx, stripped[:90]))
            elif k == "user":
                st["has_user"] = True
                usr = v.split(":")[0].lower()
                if usr in {"root", "0"}:
                    st["user_root"] = True
                    findings.append(Finding("CSL108", "high", "privilege", f"[{current_svc}] Explicitly configured to run as root (`user: {v}`).", idx, stripped[:90]))
            elif k == "read_only" and v.lower() == "true":
                st["has_read_only"] = True
            elif k == "pid" and v.lower() == "host":
                findings.append(Finding("CSL109", "high", "privilege", f"[{current_svc}] `pid: host` exposes host process namespace.", idx, stripped[:90]))
            elif section == "environment" and SECRET_KEY_RE.search(stripped):
                findings.append(Finding("CSL106", "high", "secrets", f"[{current_svc}] Hardcoded secret value in environment mapping.", idx, k + ": [REDACTED]"))
            continue

        if stripped.startswith("-"):
            item = stripped[1:].strip().strip("\"'")
            if section == "volumes" and DOCKER_SOCK_RE.search(item):
                findings.append(Finding("CSL104", "high", "privilege", f"[{current_svc}] Mounts Docker socket (`/var/run/docker.sock`) — enables container escape.", idx, stripped[:90]))
            elif section == "ports":
                pm = PORT_MAP_RE.match(raw)
                val = (pm.group(1) if pm else item).split("#", 1)[0].strip()
                parts = val.split(":")
                # Exposed on all interfaces when written as "8080:8080", "0.0.0.0:8080:8080", "[::]:8080:8080", or ":8080"
                if (len(parts) == 2 and parts[0].strip().isdigit()) or val.startswith(("[::]:", "0.0.0.0:", ":")):
                    findings.append(Finding("CSL105", "high", "network", f"[{current_svc}] Port `{val}` binds to all interfaces (0.0.0.0) — prefix with `127.0.0.1:` unless reverse-proxied with auth.", idx, stripped[:90]))
            elif section == "cap_add" and item.upper() in {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE"}:
                findings.append(Finding("CSL110", "high", "privilege", f"[{current_svc}] Dangerous Linux capability added: `{item}`.", idx, stripped[:90]))
            elif section == "security_opt" and "no-new-privileges:true" in item.lower():
                st["has_no_new_priv"] = True
            elif section == "environment" and SECRET_KEY_RE.search(item):
                key_name = item.split("=", 1)[0]
                findings.append(Finding("CSL106", "high", "secrets", f"[{current_svc}] Hardcoded secret value in environment list.", idx, f"- {key_name}=[REDACTED]"))

    for svc, st in svc_state.items():
        if not st["has_user"]:
            findings.append(Finding("CSL108", "medium", "privilege", f"[{svc}] No explicit non-root `user:` set in compose service (verify Dockerfile USER).", st["line"]))
        if not st["has_read_only"]:
            findings.append(Finding("CSL111", "low", "hardening", f"[{svc}] Consider setting `read_only: true` with `tmpfs` for writable temp dirs.", st["line"]))
        if not st["has_no_new_priv"]:
            findings.append(Finding("CSL112", "low", "hardening", f"[{svc}] Consider adding `security_opt: [no-new-privileges:true]`.", st["line"]))

    return _finalize(path, "compose", findings)


def _classify_file(p: Path) -> str | None:
    name = p.name.lower()
    if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return "dockerfile"
    if name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"} or (
        ("compose" in name) and p.suffix.lower() in {".yml", ".yaml"}
    ):
        return "compose"
    return None


def scan_path(target: str | Path) -> list[FileAudit]:
    p = Path(target)
    if not p.exists():
        raise FileNotFoundError(f"Path not found: {p}")
    files: list[Path] = []
    if p.is_file():
        files = [p]
    else:
        for child in sorted(p.rglob("*")):
            if not child.is_file():
                continue
            if any(part in {".git", "node_modules", "__pycache__", ".venv", "venv"} for part in child.parts):
                continue
            if _classify_file(child):
                files.append(child)

    results: list[FileAudit] = []
    for f in files:
        kind = _classify_file(f)
        raw = f.read_text(encoding="utf-8", errors="replace")
        if kind == "compose" or (kind is None and f.suffix.lower() in {".yml", ".yaml"}):
            results.append(audit_compose(raw, path=str(f)))
        else:
            results.append(audit_dockerfile(raw, path=str(f)))
    return results
