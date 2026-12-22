"""Markdown (EN/ZH), JSON, and SARIF 2.1.0 report formatters for compose-sec-lint."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .scanner import FileAudit

SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def render_json(reports: list[FileAudit]) -> str:
    payload = {
        "tool": "compose-sec-lint",
        "version": __version__,
        "summary": {
            "files_scanned": len(reports),
            "passed": sum(1 for r in reports if r.verdict == "PASS"),
            "warned": sum(1 for r in reports if r.verdict == "WARN"),
            "failed": sum(1 for r in reports if r.verdict == "FAIL"),
            "total_findings": sum(len(r.findings) for r in reports),
        },
        "reports": [r.to_dict() for r in reports],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_sarif(reports: list[FileAudit]) -> str:
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for rep in reports:
        for f in rep.findings:
            if f.rule_id not in rules_seen:
                rules_seen[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.category,
                    "shortDescription": {"text": f.message},
                    "defaultConfiguration": {"level": SARIF_LEVEL.get(f.severity, "warning")},
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": SARIF_LEVEL.get(f.severity, "warning"),
                    "message": {"text": f.message},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": rep.path}, "region": {"startLine": max(1, f.line)}}}],
                }
            )
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "compose-sec-lint", "version": __version__, "informationUri": "https://github.com/dengking-lab/compose-sec-lint", "rules": list(rules_seen.values())}}, "results": results}],
        },
        indent=2,
        ensure_ascii=False,
    )


def render_markdown(reports: list[FileAudit], *, lang: str = "en") -> str:
    zh = (lang or "en").lower().startswith("zh")
    passed = sum(1 for r in reports if r.verdict == "PASS")
    warned = sum(1 for r in reports if r.verdict == "WARN")
    failed = sum(1 for r in reports if r.verdict == "FAIL")
    lines = [
        "# compose-sec-lint 安全审计报告" if zh else "# compose-sec-lint Security Audit",
        "",
        f"> {'扫描文件' if zh else 'Scanned'}: **{len(reports)}** · PASS: **{passed}** · WARN: **{warned}** · FAIL: **{failed}**",
        "",
        "| 文件 | 类型 | 状态 | 评分 | 问题数 |" if zh else "| File | Kind | Verdict | Score | Findings |",
        "| --- | --- | --- | ---: | ---: |",
    ]
    for r in reports:
        lines.append(f"| `{r.path}` | `{r.kind}` | **{r.verdict}** | {r.score}/100 | {len(r.findings)} |")
    for r in reports:
        if not r.findings:
            continue
        lines.extend(["", f"## `{r.path}` ({r.verdict} · {r.score}/100)", ""])
        for f in r.findings:
            snip = f" — `{f.snippet}`" if f.snippet else ""
            lines.append(f"- **[{f.severity.upper()}] {f.rule_id}** (line {f.line}, `{f.category}`): {f.message}{snip}")
    return "\n".join(lines).rstrip() + "\n"
