<div align="center">

# compose-sec-lint

**零依赖的 Dockerfile 与 `docker-compose.yml` 安全审计器，专为自托管 AI Agent 与开源服务打造（无需 PyYAML）。**

[English](README.md) · **简体中文** · [浏览器端审计台](https://dengking-lab.github.io/compose-sec-lint/?lang=zh)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](pyproject.toml)

</div>

---

一键拦截自托管容器最常见的高危默认项：**root 运行、无鉴权暴露 `0.0.0.0`、挂载 `docker.sock`、`privileged: true`、`:latest` 未锁版、明文硬编码密钥**，并输出 **SARIF 2.1.0** 接入 GitHub Code Scanning。

## 快速开始

```bash
python3 -m compose_sec_lint scan . --lang zh --fail-on high
python3 -m compose_sec_lint init-hardened -o compose.hardened.yml
python3 -m compose_sec_lint mcp
```

协议：[MIT](LICENSE)
