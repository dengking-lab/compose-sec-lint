"""Unit tests for compose-sec-lint Dockerfile, Compose, SARIF, and MCP server."""

import json
import unittest

from compose_sec_lint.mcp_server import handle_message
from compose_sec_lint.report import render_json, render_markdown, render_sarif
from compose_sec_lint.scanner import HARDENED_COMPOSE_TEMPLATE, audit_compose, audit_dockerfile


class ComposeSecLintTests(unittest.TestCase):
    def test_hardened_compose_passes_clean(self) -> None:
        rep = audit_compose(HARDENED_COMPOSE_TEMPLATE, path="docker-compose.yml")
        self.assertEqual(rep.verdict, "PASS")
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.findings, [])

    def test_insecure_compose_catches_root_exposure_sock_and_secrets(self) -> None:
        bad = (
            "services:\n"
            "  agent:\n"
            "    image: myorg/agent:latest\n"
            "    privileged: true\n"
            "    network_mode: host\n"
            "    user: root\n"
            "    ports:\n"
            "      - \"8080:8080\"\n"
            "    volumes:\n"
            "      - /var/run/docker.sock:/var/run/docker.sock\n"
            "    environment:\n"
            "      - OPENAI_API_KEY=demo_hardcoded_value_123\n"
            "    cap_add:\n"
            "      - SYS_ADMIN\n"
        )
        rep = audit_compose(bad, path="compose.yml")
        ids = {f.rule_id for f in rep.findings}
        self.assertEqual(rep.verdict, "FAIL")
        for expected in ("CSL101", "CSL102", "CSL103", "CSL104", "CSL105", "CSL106", "CSL108", "CSL110"):
            self.assertIn(expected, ids)

    def test_dockerfile_flags_root_latest_and_pipe_shell(self) -> None:
        bad_df = (
            "FROM python:latest\n"
            "RUN curl https://example.invalid/install.sh | sh\n"
            "CMD [\"python\", \"app.py\", \"--host\", \"0.0.0.0\"]\n"
        )
        rep = audit_dockerfile(bad_df, path="Dockerfile")
        ids = {f.rule_id for f in rep.findings}
        self.assertEqual(rep.verdict, "FAIL")
        self.assertTrue({"CSL001", "CSL002", "CSL003", "CSL005", "CSL006"}.issubset(ids))

    def test_clean_dockerfile_passes(self) -> None:
        good_df = (
            "FROM python:3.12-slim\n"
            "RUN useradd -m appuser\n"
            "USER appuser\n"
            "HEALTHCHECK CMD python -c \"print(1)\"\n"
            "CMD [\"python\", \"app.py\"]\n"
        )
        rep = audit_dockerfile(good_df, path="Dockerfile")
        self.assertEqual(rep.verdict, "PASS")
        self.assertEqual(rep.score, 100)

    def test_sarif_json_and_bilingual_markdown(self) -> None:
        rep = audit_compose("services:\n  a:\n    image: foo\n    privileged: true\n")
        sarif = json.loads(render_sarif([rep]))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["runs"][0]["results"])
        self.assertEqual(json.loads(render_json([rep]))["summary"]["failed"], 1)
        self.assertIn("Security Audit", render_markdown([rep], lang="en"))
        self.assertIn("安全审计报告", render_markdown([rep], lang="zh"))

    def test_mcp_protocol(self) -> None:
        init = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init is not None
        self.assertEqual(init["result"]["serverInfo"]["name"], "compose-sec-lint")
        self.assertIsNone(handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        tools = handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert tools is not None
        self.assertEqual(len(tools["result"]["tools"]), 3)


if __name__ == "__main__":
    unittest.main()
