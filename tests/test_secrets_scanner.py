from __future__ import annotations

import unittest
from pathlib import Path

from repo_risk_radar.scanners.secrets import scan_for_secrets

from helpers import temp_repo


class SecretsScannerTest(unittest.TestCase):
    def test_flags_private_keys_platform_tokens_and_generic_secrets(self) -> None:
        with temp_repo() as tmp:
            root = Path(tmp)
            (root / ".env").write_text(
                "\n".join(
                    [
                        "-----BEGIN " + "PRIVATE KEY-----",
                        "AWS_ACCESS_KEY_ID=" + "AKIA" + "1234567890ABCDEF",
                        "API_KEY=" + "abc123" * 5,
                    ]
                ),
                encoding="utf-8",
            )

            findings = scan_for_secrets(root)
            rule_ids = {finding.rule_id for finding in findings}

        self.assertIn("SEC001", rule_ids)
        self.assertIn("SEC002", rule_ids)
        self.assertIn("SEC003", rule_ids)

    def test_skips_placeholder_secret_values(self) -> None:
        with temp_repo() as tmp:
            root = Path(tmp)
            (root / ".env").write_text(
                "API_KEY=replace_me_with_your_real_api_key",
                encoding="utf-8",
            )

            findings = scan_for_secrets(root)

        self.assertEqual([], findings)


if __name__ == "__main__":
    unittest.main()
