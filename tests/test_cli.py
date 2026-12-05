import contextlib
import io
import json
import sys

from repo_scan import cli

from . import fakes
from .helpers import TempRepoTest


def run(args, env=None, **kw):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(args, env=env if env is not None else {}, which=kw.pop("which", lambda _n: None), **kw)
    return code, out.getvalue(), err.getvalue()


class CliTests(TempRepoTest):
    def test_clean_repo_exits_zero(self):
        self.write("a.txt", "nothing to see here\n")
        code, out, _ = run([str(self.root), "--no-gitleaks"])
        self.assertEqual(0, code)
        self.assertIn("No findings", out)

    def test_findings_exit_one_with_line_numbers_and_masking(self):
        value = fakes.secret_value()
        self.write("src/a.py", "x = 1\n" + fakes.assignment(value=value) + "\n")
        code, out, _ = run([str(self.root), "--no-gitleaks"])
        self.assertEqual(1, code)
        self.assertIn("src/a.py:2:", out)
        self.assertIn("secret-assignment", out)
        self.assertNotIn(value, out)

    def test_show_values_prints_raw(self):
        value = fakes.secret_value()
        self.write("a.txt", fakes.assignment(value=value))
        _, out, _ = run([str(self.root), "--no-gitleaks", "--show-values"])
        self.assertIn(value, out)

    def test_json_output(self):
        value = fakes.secret_value()
        self.write("a.txt", fakes.assignment(value=value))
        code, out, _ = run([str(self.root), "--json", "--no-gitleaks"])
        doc = json.loads(out)
        self.assertEqual(1, code)
        self.assertEqual(1, doc["summary"]["findings"])
        f = doc["findings"][0]
        self.assertEqual({"path", "line", "column", "rule", "category", "severity", "masked", "snippet", "source"},
                         set(f))
        self.assertEqual(("a.txt", 1, "secret-assignment"), (f["path"], f["line"], f["rule"]))
        self.assertNotIn(value, out)
        self.assertEqual("not_requested", doc["grok"]["status"])
        self.assertEqual("disabled", doc["gitleaks"]["status"])

    def test_json_clean_exit_zero(self):
        self.write("a.txt", "hello\n")
        code, out, _ = run([str(self.root), "--json", "--no-gitleaks"])
        self.assertEqual(0, code)
        self.assertEqual([], json.loads(out)["findings"])

    def test_errors_exit_two(self):
        self.assertEqual(2, run([str(self.root / "nope")])[0])
        self.write("bad.toml", "= nope")
        self.assertEqual(2, run([str(self.root), "--config", str(self.root / "bad.toml")])[0])

    def test_config_discovery_and_deny_terms(self):
        self.write(".repo-scan.toml", '[deny]\nterms = ["Jane Q. Example"]\n')
        self.write("a.txt", "author: Jane Q. Example\n")
        code, out, _ = run([str(self.root), "--no-gitleaks"])
        self.assertEqual(1, code)
        self.assertIn("deny-term", out)

    def test_config_allow_makes_scan_clean(self):
        self.write(".repo-scan.toml", '[allow]\npaths = ["fixtures/**"]\n')
        self.write("fixtures/a.txt", fakes.assignment())
        self.assertEqual(0, run([str(self.root), "--no-gitleaks"])[0])

    def test_module_entrypoint_is_importable(self):
        self.assertTrue(callable(cli.main))
        self.assertIn("repo_scan", sys.modules)
