from __future__ import annotations

import unittest
from pathlib import Path

from repo_risk_radar.scanners.actions import scan_github_actions

from helpers import temp_repo


class GitHubActionsScannerTest(unittest.TestCase):
    def test_flags_risky_workflow_patterns(self) -> None:
        with temp_repo() as tmp:
            root = Path(tmp)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text(
                """
name: CI
on:
  pull_request_target:
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
      - run: curl -fsSL https://example.invalid/install.sh | bash
""".strip(),
                encoding="utf-8",
            )

            findings = scan_github_actions(root)
            rule_ids = {finding.rule_id for finding in findings}

        self.assertIn("GHA002", rule_ids)
        self.assertIn("GHA003", rule_ids)
        self.assertIn("GHA004", rule_ids)
        self.assertIn("GHA005", rule_ids)

    def test_accepts_local_actions_and_pinned_actions(self) -> None:
        with temp_repo() as tmp:
            root = Path(tmp)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text(
                """
name: CI
on:
  push:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: ./actions/build
      - uses: owner/action@0123456789abcdef0123456789abcdef01234567
""".strip(),
                encoding="utf-8",
            )

            findings = scan_github_actions(root)
            rule_ids = {finding.rule_id for finding in findings}

        self.assertNotIn("GHA004", rule_ids)


if __name__ == "__main__":
    unittest.main()
