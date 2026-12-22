"""Zero-dependency stdio MCP server for compose-sec-lint."""

from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .scanner import HARDENED_COMPOSE_TEMPLATE, audit_compose, audit_dockerfile, scan_path

PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "scan_container_configs",
        "description": "Scan Dockerfile and docker-compose.yml files under a path for root execution, 0.0.0.0 exposure, docker.sock mounts, privileged mode, and hardcoded secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "File or directory path to audit."}},
            "required": ["path"],
        },
    },
    {
        "name": "audit_container_text",
        "description": "Audit raw Dockerfile or docker-compose YAML text directly.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string"},
                "kind": {"type": "string", "enum": ["dockerfile", "compose"], "default": "compose"},
            },
            "required": ["content"],
        },
    },
    {
        "name": "get_hardened_compose",
        "description": "Return a hardened, non-root, loopback-bound docker-compose.yml starter template.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _text_res(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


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
                reps = scan_path(str(args["path"]))
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps([r.to_dict() for r in reps], indent=2))}
            if name == "audit_container_text":
                kind = str(args.get("kind") or "compose")
                rep = audit_dockerfile(str(args["content"])) if kind == "dockerfile" else audit_compose(str(args["content"]))
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps(rep.to_dict(), indent=2))}
            if name == "get_hardened_compose":
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(HARDENED_COMPOSE_TEMPLATE)}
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
