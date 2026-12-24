"""Zero-dependency stdio MCP server for compose-sec-lint."""

from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .scanner import HARDENED_COMPOSE_TEMPLATE, audit_compose, audit_dockerfile, scan_path

PROTOCOL_VERSION = "2024-11-05"

AUDIT_ITEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "path": {"type": "string", "description": "Scanned file path or logical label."},
        "kind": {"type": "string", "enum": ["dockerfile", "compose"], "description": "Detected container configuration type."},
        "score": {"type": "integer", "description": "Security score from 0 to 100."},
        "verdict": {"type": "string", "enum": ["PASS", "WARN", "FAIL"], "description": "Overall audit verdict."},
        "max_severity": {"type": "string", "enum": ["none", "low", "medium", "high"], "description": "Highest finding severity detected."},
        "findings": {
            "type": "array",
            "description": "List of security findings with rule IDs and line numbers.",
            "items": {
                "type": "object",
                "properties": {
                    "rule_id": {"type": "string"},
                    "severity": {"type": "string", "enum": ["low", "medium", "high"]},
                    "category": {"type": "string"},
                    "message": {"type": "string"},
                    "line": {"type": "integer"},
                    "snippet": {"type": "string"},
                },
                "required": ["rule_id", "severity", "category", "message", "line"],
            },
        },
    },
    "required": ["path", "kind", "score", "verdict", "max_severity", "findings"],
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "scan_container_configs",
        "title": "Scan Container Config Files",
        "description": "Recursively scan Dockerfile and docker-compose.yml files under a local filesystem path for root execution, 0.0.0.0 or [::]: exposure, docker.sock mounts, privileged mode, unpinned tags, and hardcoded secrets. Use this for files on disk; use audit_container_text for inline content. Read-only; returns structured audit verdicts (CSL001-CSL112) or an error if the path does not exist.",
        "annotations": {
            "title": "Scan Container Config Files",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Local file or directory path containing Dockerfiles or Compose YAML files to audit.",
                }
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "audits": {"type": "array", "items": AUDIT_ITEM_SCHEMA, "description": "Audit reports for all matched files."}
            },
            "required": ["audits"],
        },
    },
    {
        "name": "audit_container_text",
        "title": "Audit Inline Container Config Text",
        "description": "Audit raw Dockerfile or docker-compose YAML text pasted inline for security misconfigurations without reading from disk. Use this when reviewing snippets or proposed edits; use scan_container_configs for repository directories. Read-only and deterministic; returns a security score, verdict, and line-numbered findings.",
        "annotations": {
            "title": "Audit Inline Container Config Text",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {
                    "type": "string",
                    "description": "Raw Dockerfile instructions or docker-compose YAML text to evaluate.",
                },
                "kind": {
                    "type": "string",
                    "enum": ["dockerfile", "compose"],
                    "default": "compose",
                    "description": "Format of the inline content: 'dockerfile' for Dockerfiles or 'compose' for docker-compose YAML.",
                },
            },
            "required": ["content"],
            "additionalProperties": False,
        },
        "outputSchema": AUDIT_ITEM_SCHEMA,
    },
    {
        "name": "get_hardened_compose",
        "title": "Get Hardened Compose Starter Template",
        "description": "Return a baseline hardened docker-compose.yml starter template configured with non-root UID 10001, read-only root filesystem, dropped capabilities, no-new-privileges, loopback-only port binding, and a healthcheck. Takes no arguments and modifies no files; use as a reference when fixing findings from the audit tools.",
        "annotations": {
            "title": "Get Hardened Compose Starter Template",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "template": {"type": "string", "description": "Hardened docker-compose.yml YAML starter template."}
            },
            "required": ["template"],
        },
    },
]


def _text_res(text: str, *, is_error: bool = False, structured: dict[str, Any] | None = None) -> dict[str, Any]:
    res: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": is_error}
    if structured is not None and not is_error:
        res["structuredContent"] = structured
    return res


def handle_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if mid is None:
        return None
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION, "capabilities": {"tools": {}}, "serverInfo": {"name": "compose-sec-lint", "version": __version__}}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        try:
            if name == "scan_container_configs":
                reps = [r.to_dict() for r in scan_path(str(args["path"]))]
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps(reps, indent=2), structured={"audits": reps})}
            if name == "audit_container_text":
                kind = str(args.get("kind") or "compose")
                if kind not in {"dockerfile", "compose"}:
                    raise ValueError(f"Unsupported kind '{kind}'; expected 'dockerfile' or 'compose'.")
                rep = (audit_dockerfile(str(args["content"])) if kind == "dockerfile" else audit_compose(str(args["content"]))).to_dict()
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps(rep, indent=2), structured=rep)}
            if name == "get_hardened_compose":
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(HARDENED_COMPOSE_TEMPLATE, structured={"template": HARDENED_COMPOSE_TEMPLATE})}
            return {"jsonrpc": "2.0", "id": mid, "result": _text_res(f"Unknown tool: {name}", is_error=True)}
        except (OSError, KeyError, ValueError) as exc:
            return {"jsonrpc": "2.0", "id": mid, "result": _text_res(str(exc), is_error=True)}
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio() -> int:
    for line in sys.stdin:
        s = line.strip()
        if not s:
            continue
        try:
            msg = json.loads(s)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        if isinstance(msg, dict):
            resp = handle_message(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
    return 0
