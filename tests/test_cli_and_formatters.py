from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from repo_risk_radar.cli import main
from repo_risk_radar.formatters import findings_json
from repo_risk_radar.models import Finding

from helpers import temp_repo

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class CliAndFormatterTest(unittest.TestCase):
    def test_json_formatter_shape(self) -> None:
        finding = Finding(
            rule_id="OSS001",
            title="Security policy is missing",
            severity="medium",
            message="No SECURITY.md file was found.",
            recommendation="Add SECURITY.md.",
        )

        root = Path("repo")
        payload = json.loads(findings_json(root, [finding]))

        self.assertEqual(str(root), payload["path"])
        self.assertEqual({"medium": 1}, payload["summary"])
        self.assertEqual("OSS001", payload["findings"][0]["rule_id"])

    def test_cli_scan_json_smoke(self) -> None:
        with temp_repo() as tmp:
            root = Path(tmp)
            _write_minimal_hygiene_files(root)
            result = _run_module(["scan", str(root), "--format", "json"])

        self.assertEqual(0, result.returncode, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual([], payload["findings"])

    def test_cli_rules_smoke(self) -> None:
        result = _run_module(["rules"])

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("GHA001", result.stdout)
        self.assertIn("OSS001", result.stdout)

    def test_invalid_path_exits_with_error_code(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            main(["scan", "path-that-does-not-exist"])

        self.assertEqual(2, raised.exception.code)


def _run_module(args: list[str]) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(PROJECT_ROOT / "src")
    return subprocess.run(
        [sys.executable, "-m", "repo_risk_radar", *args],
        cwd=PROJECT_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _write_minimal_hygiene_files(root: Path) -> None:
    (root / "SECURITY.md").write_text("security", encoding="utf-8")
    (root / "LICENSE").write_text("license", encoding="utf-8")
    (root / "CHANGELOG.md").write_text("changelog", encoding="utf-8")
    (root / "CONTRIBUTING.md").write_text("contributing", encoding="utf-8")
    (root / ".github" / "ISSUE_TEMPLATE").mkdir(parents=True)


if __name__ == "__main__":
    unittest.main()
