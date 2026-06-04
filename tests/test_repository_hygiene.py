from __future__ import annotations

import unittest
from pathlib import Path

from repo_risk_radar.scanners.repository import scan_repository_hygiene

from helpers import temp_repo


class RepositoryHygieneScannerTest(unittest.TestCase):
    def test_flags_missing_oss_hygiene_files(self) -> None:
        with temp_repo() as tmp:
            findings = scan_repository_hygiene(Path(tmp))
            rule_ids = {finding.rule_id for finding in findings}

        self.assertEqual({"OSS001", "OSS002", "OSS003", "OSS004", "OSS005"}, rule_ids)

    def test_accepts_expected_oss_hygiene_files(self) -> None:
        with temp_repo() as tmp:
            root = Path(tmp)
            _write_minimal_hygiene_files(root)

            findings = scan_repository_hygiene(root)

        self.assertEqual([], findings)


def _write_minimal_hygiene_files(root: Path) -> None:
    (root / "SECURITY.md").write_text("security", encoding="utf-8")
    (root / "LICENSE").write_text("license", encoding="utf-8")
    (root / "CHANGELOG.md").write_text("changelog", encoding="utf-8")
    (root / "CONTRIBUTING.md").write_text("contributing", encoding="utf-8")
    (root / ".github" / "ISSUE_TEMPLATE").mkdir(parents=True)


if __name__ == "__main__":
    unittest.main()
