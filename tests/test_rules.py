import unittest

from repo_scan.config import Config
from repo_scan.rules import ALL_RULE_NAMES
from repo_scan.scanner import scan_text

from . import fakes


def rules_found(line: str, cfg: Config | None = None) -> set[str]:
    return {f.rule for f in scan_text("a.txt", line, cfg or Config())}


class DetectionTests(unittest.TestCase):
    def test_private_key_header(self):
        self.assertIn("private-key-header", rules_found(fakes.pem_header()))
        self.assertIn("private-key-header", rules_found("-----BEGIN " + "PRIVATE KEY-----"))

    def test_wif_private_key(self):
        self.assertIn("wif-private-key", rules_found("key: " + fakes.wif_key()))

    def test_api_token_formats(self):
        cases = {
            "aws-access-key-id": fakes.aws_key(),
            "github-token": fakes.github_token(),
            "stripe-key": fakes.stripe_key(),
            "slack-token": fakes.slack_token(),
            "xai-api-key": fakes.xai_key(),
            "gitlab-token": "glpat-" + "abcDEF123456" * 2,
            "google-api-key": "AIza" + "Sy" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6q",
            "jwt": "eyJ" + "hbGciOiJIUzI1" + ".eyJ" + "zdWIiOiIxMjM0" + ".abcDEF123456_-xyz",
            "npm-token": "npm_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5",
            "slack-webhook-url": "hooks.slack.com/services/T" + "ABC12345/B" + "ABC12345/" + "abcdEFGH1234",
        }
        for rule, value in cases.items():
            with self.subTest(rule=rule):
                self.assertIn(rule, rules_found(f"x = {value}"))

    def test_url_with_credentials(self):
        url = "postgres://user:" + fakes.secret_value() + "@db.example.com/app"
        self.assertIn("url-with-credentials", rules_found(url))

    def test_secret_assignments(self):
        for line in (
            fakes.assignment("api_key"),
            fakes.assignment("DB_PASSWORD", quote="'"),
            fakes.assignment("client_secret", quote=""),
            '{"auth_token": "' + fakes.secret_value() + '"}',
            "export SECRET_TOKEN=" + fakes.secret_value(),
        ):
            with self.subTest(line=line):
                self.assertIn("secret-assignment", rules_found(line))

    def test_secret_assignment_ignores_placeholders_and_code(self):
        for line in (
            'api_key = "changeme"',
            'password = "<your password>"',
            "token = os.environ['TOKEN']",
            "secret = get_secret(name)",
            'api_key: "${API_KEY}"',
            "token: string",
            'password = "aaaaaaaaaaaa"',
            "const token = useToken();",
        ):
            with self.subTest(line=line):
                self.assertNotIn("secret-assignment", rules_found(line))

    def test_seed_phrase_wordlist_and_keyword(self):
        self.assertIn("seed-phrase-wordlist", rules_found('words: "' + fakes.seed_phrase(12) + '"'))
        self.assertIn("seed-phrase-wordlist", rules_found(fakes.seed_phrase(24)))
        self.assertIn("seed-phrase-keyword", rules_found("mnemonic: " + " ".join(["qwerty"] * 12)))

    def test_seed_phrase_ignores_short_runs_and_prose(self):
        self.assertNotIn("seed-phrase-wordlist", rules_found(fakes.seed_phrase(11)))
        self.assertEqual(set(), rules_found("This is just an ordinary sentence about nothing in particular."))

    def test_private_hosts(self):
        self.assertIn("private-ip", rules_found("host " + fakes.private_ip()))
        self.assertIn("private-ip", rules_found("host=" + fakes.private_ip_10()))
        self.assertIn("private-ip", rules_found("addr " + ".".join(["100", "64", "0", "9"])))
        self.assertIn("internal-hostname", rules_found("connect to " + fakes.internal_host()))

    def test_private_hosts_false_positives(self):
        for line in ("ip 8.8.8.8", "version 10.2.3", "v1.2.3.4.5", "cp .env.local .env", "see config.local.js"):
            with self.subTest(line=line):
                self.assertEqual(set(), rules_found(line))

    def test_email(self):
        self.assertIn("email", rules_found("contact " + fakes.email()))

    def test_email_false_positives(self):
        for line in ("img@2x.png", "user@example.com", "pkg@1.2.3"):
            with self.subTest(line=line):
                self.assertNotIn("email", rules_found(line))

    def test_overlapping_generic_matches_are_collapsed(self):
        found = [f.rule for f in scan_text("a.txt", "GITHUB_TOKEN=" + fakes.github_token(), Config())]
        self.assertEqual(["github-token"], found)
        url = "DB=postgres://u:" + fakes.secret_value() + "@" + fakes.internal_host() + "/x"
        self.assertEqual(["url-with-credentials", "internal-hostname"],
                         [f.rule for f in scan_text("a.txt", url, Config())])

    def test_every_rule_name_is_known_and_unique(self):
        self.assertEqual(len(ALL_RULE_NAMES), len(set(ALL_RULE_NAMES)))
        self.assertIn("seed-phrase-wordlist", ALL_RULE_NAMES)

    def test_line_and_column_numbers(self):
        text = "first\nsecond\n  " + fakes.assignment() + "\n"
        (f,) = [f for f in scan_text("a.txt", text, Config()) if f.rule == "secret-assignment"]
        self.assertEqual(f.line, 3)
        self.assertGreater(f.column, 1)


if __name__ == "__main__":
    unittest.main()
