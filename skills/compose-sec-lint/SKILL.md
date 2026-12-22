---
name: compose-sec-lint
description: Audit Dockerfile and docker-compose.yml configs for root execution, 0.0.0.0 port exposure, mounted Docker sockets, privileged mode, and hardcoded secrets before deploying self-hosted AI tools.
---

# compose-sec-lint Skill

Run `compose-sec-lint` before self-hosting any open-source AI agent or web service with Docker.

## Quick Commands

```bash
# Scan Dockerfile and compose files (exits 2 on high-severity issues)
python3 -m compose_sec_lint scan . --fail-on high

# Export SARIF 2.1.0 for GitHub Code Scanning
python3 -m compose_sec_lint scan . --format sarif -o compose-sec.sarif

# Generate a hardened starter compose file
python3 -m compose_sec_lint init-hardened -o compose.hardened.yml
```
