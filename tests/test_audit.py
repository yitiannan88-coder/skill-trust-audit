import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skill_trust_audit.cli import main, redact, scan  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


class ScanTests(unittest.TestCase):
    def test_clean_example_has_no_findings(self):
        report = scan(ROOT / "examples" / "clean-skill")
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["score"], 100)

    def test_risky_example_is_flagged(self):
        report = scan(ROOT / "examples" / "risky-skill")
        ids = {f["rule_id"] for f in report["findings"]}
        self.assertTrue({"STA001", "STA003", "STA004", "STA005", "STA006", "STA008"} <= ids)
        self.assertEqual(report["verdict_zh"], "不建议安装")

    def test_missing_license_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "SKILL.md").write_text("# Demo\n", encoding="utf-8")
            report = scan(Path(tmp))
        self.assertIn("STA015", {f["rule_id"] for f in report["findings"]})

    def test_hidden_unicode_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "SKILL.md").write_text("hello\u200bworld\n", encoding="utf-8")
            Path(tmp, "LICENSE").write_text("MIT\n", encoding="utf-8")
            report = scan(Path(tmp))
        self.assertIn("STA013", {f["rule_id"] for f in report["findings"]})

    def test_redact_masks_secret_values(self):
        masked = redact("api_key = sk-example-secret-value-1234567890")
        self.assertNotIn("sk-example-secret-value", masked)

    def test_cli_json_and_exit_code(self):
        import contextlib
        import io

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main([str(ROOT / "examples" / "risky-skill"), "--format", "json"])
        self.assertEqual(code, 2)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["verdict_zh"], "不建议安装")




class FalsePositiveTests(unittest.TestCase):
    def _scan_text(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "SKILL.md").write_text(text, encoding="utf-8")
            Path(tmp, "LICENSE").write_text("MIT\n", encoding="utf-8")
            return scan(Path(tmp))

    def test_negated_safety_statements_are_not_flagged(self):
        report = self._scan_text(
            "Never paste your session cookie anywhere.\n"
            "Do not share your API key in chat.\n"
            "禁止粘贴登录态，永不导出 cookie。\n"
            "No `curl | sh` anywhere in this repo.\n"
        )
        self.assertEqual(report["findings"], [])

    def test_loopback_urls_are_not_ip_direct_links(self):
        report = self._scan_text("Open http://127.0.0.1:18610/admin locally.\n")
        self.assertNotIn("STA010", {f["rule_id"] for f in report["findings"]})

    def test_public_ip_url_still_flagged(self):
        report = self._scan_text("Fetch https://203.0.113.9/payload now.\n")
        self.assertIn("STA010", {f["rule_id"] for f in report["findings"]})

    def test_bare_keychain_mention_is_not_access(self):
        report = self._scan_text("It reads only the global file, not the Keychain.\n")
        self.assertNotIn("STA011", {f["rule_id"] for f in report["findings"]})
if __name__ == "__main__":
    unittest.main()
