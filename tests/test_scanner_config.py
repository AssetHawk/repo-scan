import unittest
from pathlib import Path

from repo_scan.config import Config, ConfigError, load_config, parse_config
from repo_scan.models import mask_value, remask_untrusted_snippet
from repo_scan.scanner import scan_path, scan_text

from . import fakes
from .helpers import TempRepoTest


def cfg_from(toml_dict: dict) -> Config:
    return parse_config(toml_dict)


class WalkTests(TempRepoTest):
    def rules(self, cfg=None, **kw):
        findings, stats = scan_path(self.root, cfg or Config(), **kw)
        return sorted({(f.path, f.rule) for f in findings}), stats

    def test_skips_git_node_modules_and_binaries(self):
        line = fakes.assignment()
        self.write(".git/config", line)
        self.write("node_modules/pkg/index.js", line)
        self.write("image.bin", b"\x00\x01\x02" + line.encode())
        self.write("src/app.py", line)
        found, stats = self.rules()
        self.assertEqual([("src/app.py", "secret-assignment")], found)
        self.assertEqual(1, stats.files_scanned)
        self.assertEqual(1, stats.files_skipped)

    def test_skips_oversized_files(self):
        self.write("big.txt", fakes.assignment() + "\n" + "x" * 5000)
        found, stats = self.rules(Config(max_file_size=1000))
        self.assertEqual([], found)
        self.assertEqual(1, stats.files_skipped)

    def test_respects_gitignore_including_nested_and_negation(self):
        line = fakes.assignment()
        self.write(".gitignore", "secrets.txt\nbuild/\n*.log\n!keep.log\n")
        self.write("secrets.txt", line)
        self.write("build/out.txt", line)
        self.write("a.log", line)
        self.write("keep.log", line)
        self.write("pkg/.gitignore", "local.cfg\n")
        self.write("pkg/local.cfg", line)
        self.write("pkg/other.cfg", line)
        self.write("visible.txt", line)
        found, _ = self.rules()
        self.assertEqual(
            sorted(["keep.log", "pkg/other.cfg", "visible.txt"]), sorted({p for p, _ in found})
        )

    def test_no_gitignore_scans_ignored_files(self):
        self.write(".gitignore", "secrets.txt\n")
        self.write("secrets.txt", fakes.assignment())
        found, _ = self.rules(Config(respect_gitignore=False))
        self.assertEqual([("secrets.txt", "secret-assignment")], found)

    def test_scans_a_single_file(self):
        p = self.write("one.txt", fakes.assignment())
        findings, _ = scan_path(p, Config())
        self.assertEqual(["one.txt"], [f.path for f in findings])


class ConfigTests(TempRepoTest):
    def scan(self, text, cfg, rel="src/a.py"):
        return scan_text(rel, text, cfg)

    def test_allow_paths(self):
        cfg = cfg_from({"allow": {"paths": ["tests/fixtures/**", "*.md"]}})
        self.assertEqual([], self.scan(fakes.assignment(), cfg, "tests/fixtures/x/y.txt"))
        self.assertEqual([], self.scan(fakes.assignment(), cfg, "docs/readme.md"))
        self.assertTrue(self.scan(fakes.assignment(), cfg, "src/y.txt"))

    def test_allow_patterns_and_values(self):
        value = fakes.secret_value()
        text = fakes.assignment(value=value)
        self.assertEqual([], self.scan(text, cfg_from({"allow": {"patterns": ["^Qx7"]}})))
        self.assertEqual([], self.scan(text, cfg_from({"allow": {"values": [value]}})))
        self.assertTrue(self.scan(text, cfg_from({"allow": {"patterns": ["^nomatch"]}})))

    def test_allow_rules_disables_rule(self):
        text = "mail " + fakes.email()
        self.assertTrue(self.scan(text, Config()))
        self.assertEqual([], self.scan(text, cfg_from({"allow": {"rules": ["email"]}})))

    def test_allow_email_domains(self):
        text = "mail " + fakes.email()
        cfg = cfg_from({"allow": {"email_domains": ["corp-mail.test"]}})
        self.assertEqual([], self.scan(text, cfg))
        self.assertEqual([], self.scan("mail user@example.org", Config()))

    def test_allow_findings_entries(self):
        text = "a\n" + fakes.assignment() + "\n"
        cfg = cfg_from({"allow": {"findings": [{"path": "src/a.py", "rule": "secret-assignment", "line": 2}]}})
        self.assertEqual([], self.scan(text, cfg))
        wrong_line = cfg_from({"allow": {"findings": [{"path": "src/a.py", "line": 9}]}})
        self.assertTrue(self.scan(text, wrong_line))

    def test_inline_allow_marker(self):
        self.assertEqual([], self.scan(fakes.assignment() + "  # repo-scan: allow", Config()))

    def test_deny_terms_are_case_insensitive_and_whole_word(self):
        cfg = cfg_from({"deny": {"terms": ["Jane Q. Example", "acme-corp"]}})
        hits = self.scan("by JANE q. example and ACME-CORP, not acme-corporation", cfg)
        self.assertEqual(["deny-term", "deny-term"], [f.rule for f in hits])

    def test_deny_patterns(self):
        cfg = cfg_from({"deny": {"patterns": [r"internal-[a-z]+-\d+"]}})
        hits = self.scan("see internal-billing-42 for details", cfg)
        self.assertEqual(["deny-pattern"], [f.rule for f in hits])

    def test_invalid_config_raises(self):
        with self.assertRaises(ConfigError):
            cfg_from({"deny": {"patterns": ["("]}})
        with self.assertRaises(ConfigError):
            cfg_from({"allow": {"rules": ["no-such-rule"]}})
        with self.assertRaises(ConfigError):
            cfg_from({"deny": {"terms": "not-a-list"}})

    def test_load_config_discovery_and_errors(self):
        self.write(".repo-scan.toml", '[deny]\nterms = ["foo-term"]\n')
        cfg, path = load_config(None, self.root)
        self.assertEqual(["foo-term"], cfg.deny_terms)
        self.assertEqual(self.root / ".repo-scan.toml", path)
        self.write("bad.toml", "this is = = not toml")
        with self.assertRaises(ConfigError):
            load_config(str(self.root / "bad.toml"), self.root)
        with self.assertRaises(ConfigError):
            load_config(str(self.root / "missing.toml"), self.root)

    def test_example_config_loads_and_works(self):
        example = Path(__file__).resolve().parent.parent / "repo-scan.example.toml"
        cfg, _ = load_config(str(example), self.root)
        self.assertTrue(cfg.deny_terms)
        hit = self.scan("written by " + cfg.deny_terms[0], cfg)
        self.assertEqual(["deny-term"], [f.rule for f in hit])


class MaskingTests(unittest.TestCase):
    def test_mask_value(self):
        self.assertEqual("*" * 8, mask_value("abcdefgh"))
        self.assertEqual("****", mask_value("ab"))
        masked = mask_value("abcdefghijklmnop")
        self.assertEqual("ab******op", masked)

    def test_findings_never_expose_raw_value_by_default(self):
        value = fakes.secret_value()
        (f,) = scan_text("a.txt", fakes.assignment(value=value), Config())
        self.assertNotIn(value, f.masked)
        self.assertNotIn(value, f.snippet)
        self.assertNotIn(value, str(f.to_dict()))
        self.assertNotIn(value, repr(f))

    def test_show_values_reveals(self):
        value = fakes.secret_value()
        (f,) = scan_text("a.txt", fakes.assignment(value=value), Config(), show_values=True)
        self.assertEqual(value, f.masked)

    def test_two_secrets_on_one_line_are_both_masked_in_snippet(self):
        a, b = fakes.github_token(), fakes.aws_key()
        findings = scan_text("a.txt", f"x={a} y={b}", Config())
        self.assertTrue(findings)
        for f in findings:
            self.assertNotIn(a, f.snippet)
            self.assertNotIn(b, f.snippet)

    def test_unflagged_long_tokens_in_snippet_are_masked(self):
        stray = "Zq8Xk2Lm9Pw4Rt7Vb1Nc5Hd3Jf6Sg0Ya"
        (f,) = scan_text("a.txt", f"{fakes.private_ip()} {stray}", Config())
        self.assertNotIn(stray, f.snippet)

    def test_remask_untrusted_snippet_hides_assignment_values(self):
        value = fakes.secret_value()
        out = remask_untrusted_snippet("tok=" + value)
        self.assertNotIn(value, out)
        self.assertTrue(out.startswith("tok="))
        # already-redacted text is left alone
        self.assertEqual("tok=REDACTED", remask_untrusted_snippet("tok=REDACTED"))


if __name__ == "__main__":
    unittest.main()
