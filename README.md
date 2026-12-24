<div align="center">

# compose-sec-lint

**Zero-dependency Dockerfile & `docker-compose.yml` security linter tailored for self-hosted AI agents and tools (SARIF, CLI, MCP, zero-upload browser UI).**

**English** · [简体中文](README.zh-CN.md) · [Browser Auditor](https://dengking-lab.github.io/compose-sec-lint/)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](pyproject.toml)

</div>

---

Self-hosted AI apps routinely ship with dangerous defaults: running as **`root`**, binding to **`0.0.0.0` without auth**, mounting **`/var/run/docker.sock`**, using **`:latest` tags**, or leaking secrets in compose env blocks.

`compose-sec-lint` catches these before `docker compose up` — with **zero dependencies** (no PyYAML required).

## Quick Start

```bash
python3 -m compose_sec_lint scan . --fail-on high
python3 -m compose_sec_lint scan . --format sarif -o compose-sec.sarif
python3 -m compose_sec_lint init-hardened -o compose.hardened.yml
python3 -m compose_sec_lint mcp
```

## Glama MCP Server Listing

[![dengking-lab/compose-sec-lint MCP server](https://glama.ai/mcp/servers/dengking-lab/compose-sec-lint/badges/score.svg)](https://glama.ai/mcp/servers/dengking-lab/compose-sec-lint)

`compose-sec-lint` is listed on [Glama MCP Servers](https://glama.ai/mcp/servers/dengking-lab/compose-sec-lint), where you can:

- Browse the server's tools (`3` tools, `~1,260` schema tokens) and check its quality score.
- Test the server online using [MCP Inspector](https://glama.ai/mcp/inspector).

A hardened non-root `Dockerfile` and `glama.json` are included in the repository root.

## License

[MIT](LICENSE)
