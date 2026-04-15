"""Unit tests for spac scan_secrets.

Run with:  python -m pytest tests/ -q
or:        python tests/test_scan.py
"""
from __future__ import annotations

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import scan_secrets as ss  # noqa: E402


FIXTURE = os.path.join(HERE, "fake_secrets_fixture.txt")


def _inject_tokens(text: str) -> str:
    """Slack and Stripe tokens are assembled at runtime because GitHub push
    protection blocks the literal forms even when the file is clearly a test
    fixture. The scanner sees the assembled strings; git never does."""
    slack = "xoxb-" + "1234567890-0987654321-" + "abcdefghijklmnopqrstuvwx"
    stripe = "sk_" + "live_" + "abcdefghijklmnopqrstuvwx"
    return text + f"\nSLACK_TOKEN={slack}\nSTRIPE_LIVE={stripe}\n"


class ScanTextTests(unittest.TestCase):
    def test_fixture_flags_all_high_confidence(self):
        with open(FIXTURE, "r", encoding="utf-8") as f:
            text = _inject_tokens(f.read())
        findings = ss.scan_text(text)
        names = {n for n, _ in findings}
        for required in [
            "AWS Access Key ID",
            "GitHub Token",
            "GitHub Fine-Grained PAT",
            "OpenAI API Key",
            "Anthropic API Key",
            "Google API Key",
            "Slack Token",
            "Slack Webhook",
            "Stripe Secret Key",
            "Private Key Block",
            "JWT",
        ]:
            self.assertIn(required, names, f"missing detection: {required}")

    def test_placeholders_do_not_trigger(self):
        benign = "\n".join([
            "API_KEY=YOUR_API_KEY_HERE",
            "TOKEN=<your-token>",
            "PASSWORD=${ENV_VAR}",
            "SECRET=changeme",
            "KEY=aaaaaaaaaaaaaaaa",
        ])
        findings = ss.scan_text(benign)
        self.assertEqual(findings, [], f"unexpected findings: {findings}")

    def test_low_entropy_generic_assignment_ignored(self):
        findings = ss.scan_text("PASSWORD=abababababab")
        self.assertEqual(findings, [])

    def test_allowlist_suppresses_match(self):
        tok = "ghp_" + "Q" * 36
        text = f"GITHUB_TOKEN={tok}"
        self.assertTrue(ss.scan_text(text))
        suppressed = ss.scan_text(text, allowlist=[tok])
        self.assertEqual(suppressed, [])


class EntropyTests(unittest.TestCase):
    def test_entropy_monotonic(self):
        low = ss.shannon_entropy("aaaaaaaa")
        med = ss.shannon_entropy("abababab")
        high = ss.shannon_entropy("Zx9kQmP2vL8nR4tY6wE1sA")
        self.assertLess(low, med)
        self.assertLess(med, high)
        self.assertGreater(high, 3.5)

    def test_low_entropy_repeated_pattern_ignored(self):
        # ~2.6 bits/char — below threshold.
        findings = ss.scan_text("api_key=abcabcabcabcabcabc")
        self.assertEqual(findings, [])

    def test_low_entropy_english_ignored(self):
        # Repetitive English-like text — low entropy.
        findings = ss.scan_text("password=aaaaabbbbbcccccddddd")
        self.assertEqual(findings, [])

    def test_high_entropy_value_triggers(self):
        findings = ss.scan_text("api_key=Zx9kQmP2vL8nR4tY6wE1sA")
        self.assertTrue(findings)


class ProviderPatternTests(unittest.TestCase):
    def test_twilio_sid(self):
        findings = ss.scan_text("SID=AC" + "a" * 32)
        self.assertTrue(any("Twilio" in n for n, _ in findings))

    def test_sendgrid(self):
        findings = ss.scan_text("SG." + "A" * 22 + "." + "B" * 40)
        self.assertTrue(any("SendGrid" in n for n, _ in findings))

    def test_npm_token(self):
        findings = ss.scan_text("npm_" + "A" * 36)
        self.assertTrue(any("npm" in n for n, _ in findings))

    def test_huggingface(self):
        findings = ss.scan_text("hf_" + "x" * 34)
        self.assertTrue(any("HuggingFace" in n for n, _ in findings))

    def test_digitalocean_pat(self):
        findings = ss.scan_text("dop_v1_" + "a" * 64)
        self.assertTrue(any("DigitalOcean" in n for n, _ in findings))

    def test_azure_storage_key(self):
        findings = ss.scan_text("AccountKey=" + "A" * 88)
        self.assertTrue(any("Azure Storage" in n for n, _ in findings))

    def test_gcp_service_account_marker(self):
        # Assemble at runtime to keep the literal marker out of source.
        marker = '"type"' + ': ' + '"service' + '_account"'
        findings = ss.scan_text("{" + marker + ', "project_id": "x"}')
        self.assertTrue(any("GCP" in n for n, _ in findings))


class ClassifyTests(unittest.TestCase):
    def test_commit_detected(self):
        self.assertEqual(ss.classify("git commit -m 'x'"), "commit")
        self.assertEqual(ss.classify('cd foo && git commit -am "y"'), "commit")

    def test_push_detected(self):
        self.assertEqual(ss.classify("git push origin main"), "push")
        self.assertEqual(ss.classify("git  push  --force"), "push")

    def test_unrelated_command_returns_none(self):
        self.assertIsNone(ss.classify("git status"))
        self.assertIsNone(ss.classify("rm -rf foo"))


class CommitIsAllTests(unittest.TestCase):
    def test_dash_a(self):
        self.assertTrue(ss.commit_is_all("git commit -a -m x"))

    def test_dash_am(self):
        self.assertTrue(ss.commit_is_all('git commit -am "msg"'))

    def test_long_flag(self):
        self.assertTrue(ss.commit_is_all("git commit --all -m x"))

    def test_clustered_flags(self):
        self.assertTrue(ss.commit_is_all("git commit -sam 'x'"))

    def test_no_all(self):
        self.assertFalse(ss.commit_is_all("git commit -m x"))
        self.assertFalse(ss.commit_is_all("git commit -S -m x"))

    def test_double_dash_stops_parsing(self):
        self.assertFalse(ss.commit_is_all("git commit -m x -- -a"))


class SecretFileTests(unittest.TestCase):
    def test_env_blocked(self):
        self.assertEqual(ss.classify_secret_file(".env"), "dotenv file")
        self.assertEqual(ss.classify_secret_file(".env.production"), "dotenv variant")

    def test_example_suffix_allowed(self):
        self.assertIsNone(ss.classify_secret_file(".env.example"))
        self.assertIsNone(ss.classify_secret_file("credentials.json.sample"))

    def test_private_key_files(self):
        self.assertEqual(ss.classify_secret_file("id_rsa"), "OpenSSH private key")
        self.assertEqual(ss.classify_secret_file("server.pem"), "private key (PEM)")
        self.assertEqual(ss.classify_secret_file("backup.kdbx"), "KeePass database")

    def test_ordinary_file_passes(self):
        self.assertIsNone(ss.classify_secret_file("README.md"))
        self.assertIsNone(ss.classify_secret_file("src/main.py"))


class CommitMessageExtractionTests(unittest.TestCase):
    def test_dash_m(self):
        token = "sk_live_xxx"
        self.assertEqual(
            ss.extract_commit_message(f'git commit -m "token={token}"', None),
            f"token={token}",
        )

    def test_long_message_flag(self):
        self.assertEqual(
            ss.extract_commit_message('git commit --message="hello"', None),
            "hello",
        )

    def test_fused_short_flag(self):
        self.assertEqual(ss.extract_commit_message("git commit -mhello", None), "hello")


class FileToolHandlerTests(unittest.TestCase):
    def test_write_to_env_blocked(self):
        rc = ss.handle_file_tool(
            "Write",
            {"file_path": "/repo/.env", "content": "FOO=bar"},
            cwd=None,
        )
        self.assertEqual(rc, 2)

    def test_write_with_secret_content_blocked(self):
        tok = "ghp_" + "Q" * 36  # not in .spacignore
        rc = ss.handle_file_tool(
            "Write",
            {"file_path": "/repo/config.py", "content": f'KEY = "{tok}"'},
            cwd=None,
        )
        self.assertEqual(rc, 2)

    def test_benign_write_allowed(self):
        rc = ss.handle_file_tool(
            "Write",
            {"file_path": "/repo/README.md", "content": "# hello world"},
            cwd=None,
        )
        self.assertEqual(rc, 0)

    def test_edit_with_secret_in_new_string_blocked(self):
        # AKIA + 16 chars, not the EXAMPLE token (which is allowlisted).
        fake_aws = "AKIA" + "Q2W3E4R5T6Y7U8I9"
        rc = ss.handle_file_tool(
            "Edit",
            {
                "file_path": "/repo/src/main.py",
                "old_string": "old",
                "new_string": f"AWS={fake_aws}",
            },
            cwd=None,
        )
        self.assertEqual(rc, 2)

    def test_edit_to_spacignore_exempt(self):
        rc = ss.handle_file_tool(
            "Edit",
            {
                "file_path": "/repo/.spacignore",
                "old_string": "",
                "new_string": "ghp_" + "Q" * 36,
            },
            cwd=None,
        )
        self.assertEqual(rc, 0)


class PushForceTests(unittest.TestCase):
    def test_plain_push_not_force(self):
        self.assertFalse(ss.push_is_force("git push origin main"))

    def test_dash_f(self):
        self.assertTrue(ss.push_is_force("git push -f origin main"))

    def test_long_force(self):
        self.assertTrue(ss.push_is_force("git push --force origin main"))

    def test_force_with_lease(self):
        self.assertTrue(ss.push_is_force("git push --force-with-lease"))

    def test_clustered_flags(self):
        self.assertTrue(ss.push_is_force("git push -uf origin main"))


class ConfigTests(unittest.TestCase):
    def test_disabled_rule_removed(self):
        patterns, _ = ss.apply_config({"disabled_rules": ["GitHub Token"]})
        names = [n for n, _ in patterns]
        self.assertNotIn("GitHub Token", names)
        self.assertIn("AWS Access Key ID", names)

    def test_custom_pattern_added(self):
        patterns, _ = ss.apply_config(
            {"custom_patterns": [{"name": "Corp Token", "regex": r"CORP-[A-Z0-9]{20}"}]}
        )
        names = [n for n, _ in patterns]
        self.assertIn("Corp Token", names)

    def test_invalid_regex_skipped(self):
        patterns, _ = ss.apply_config(
            {"custom_patterns": [{"name": "Bad", "regex": r"([unclosed"}]}
        )
        names = [n for n, _ in patterns]
        self.assertNotIn("Bad", names)

    def test_min_entropy_override(self):
        _, mn = ss.apply_config({"min_entropy": 4.2})
        self.assertAlmostEqual(mn, 4.2)


class SelfPathTests(unittest.TestCase):
    def test_plugin_source_is_self(self):
        self.assertTrue(ss.is_self_path(os.path.join(ss.PLUGIN_ROOT, "scripts", "x.py")))

    def test_outside_path_not_self(self):
        self.assertFalse(ss.is_self_path("/tmp/other/foo.py"))


class FindingHashTests(unittest.TestCase):
    def test_deterministic(self):
        h1 = ss._finding_hash("AWS Access Key ID", "AKIA...")
        h2 = ss._finding_hash("AWS Access Key ID", "AKIA...")
        self.assertEqual(h1, h2)

    def test_different_for_different_findings(self):
        h1 = ss._finding_hash("AWS Access Key ID", "AKIA...")
        h2 = ss._finding_hash("GitHub Token", "ghp_...")
        self.assertNotEqual(h1, h2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
