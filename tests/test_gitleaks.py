import json
import os
from pathlib import Path
import stat
import sys

from repo_scan import cli
from repo_scan.config import Config
from repo_scan.gitleaks import INSTALL_HELP, bundled_config_bytes, merge, run_gitleaks

from . import fakes
from .helpers import TempRepoTest
from .test_cli import run

FAKE_GITLEAKS = """#!{python}
import json, os, sys
argv = sys.argv[1:]
log = os.environ.get("FAKE_GITLEAKS_LOG")
if log:
    open(log, "a").write(json.dumps(argv) + "\\n")
envlog = os.environ.get("FAKE_GITLEAKS_ENVLOG")
if envlog:
    open(envlog, "w").write(json.dumps({{
        "GITLEAKS_CONFIG": os.environ.get("GITLEAKS_CONFIG"),
        "GITLEAKS_CONFIG_TOML": os.environ.get("GITLEAKS_CONFIG_TOML"),
    }}))
if argv[:1] == ["version"]:
    print(os.environ.get("FAKE_GITLEAKS_VERSION", "8.30.1"))
    sys.exit(0)
if "--config" not in argv:
    sys.stderr.write("missing --config\\n")
    sys.exit(2)
if os.environ.get("FAKE_GITLEAKS_FAIL"):
    sys.stderr.write("boom: something broke\\n")
    sys.exit(1)
report = argv[argv.index("--report-path") + 1]
src = argv[-1] if argv[0] == "dir" else argv[argv.index("--source") + 1]
match = os.environ.get("FAKE_GITLEAKS_MATCH", "tok=REDACTED")
json.dump([{{"RuleID": "fake-rule", "File": os.path.join(src, "x.txt"), "StartLine": 7,
             "StartColumn": 3, "Match": match, "Secret": "REDACTED"}}], open(report, "w"))
"""


class GitleaksTests(TempRepoTest):
    def make_fake(self, version="8.30.1", fail=False):
        bin_dir = self.root.parent / (self.root.name + "-bin")
        bin_dir.mkdir(exist_ok=True)
        self.addCleanup(lambda: [p.unlink() for p in bin_dir.iterdir()] and bin_dir.rmdir())
        exe = bin_dir / "gitleaks"
        exe.write_text(FAKE_GITLEAKS.format(python=sys.executable))
        exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
        log = bin_dir / "calls.log"
        os.environ["FAKE_GITLEAKS_VERSION"] = version
        os.environ["FAKE_GITLEAKS_LOG"] = str(log)
        for k in ("FAKE_GITLEAKS_FAIL",):
            os.environ.pop(k, None)
        if fail:
            os.environ["FAKE_GITLEAKS_FAIL"] = "1"
        self.addCleanup(lambda: [os.environ.pop(k, None) for k in
                                 ("FAKE_GITLEAKS_VERSION", "FAKE_GITLEAKS_LOG", "FAKE_GITLEAKS_FAIL")])
        return str(exe), log

    def test_missing_prints_install_instructions_and_does_not_fail_scan(self):
        self.write("a.txt", "clean\n")
        code, out, err = run([str(self.root)], which=lambda _n: None)
        self.assertEqual(0, code)
        self.assertIn("github.com/gitleaks/gitleaks", err)
        self.assertIn("brew install gitleaks", err)
        self.assertIn("releases", err)

    def test_missing_status_in_json(self):
        self.write("a.txt", "clean\n")
        _, out, _ = run([str(self.root), "--json"], which=lambda _n: None)
        self.assertEqual("missing", json.loads(out)["gitleaks"]["status"])

    def test_require_gitleaks_exits_two_when_missing(self):
        self.write("a.txt", "clean\n")
        self.assertEqual(2, run([str(self.root), "--require-gitleaks"], which=lambda _n: None)[0])

    def test_no_gitleaks_flag_never_looks_for_it(self):
        self.write("a.txt", "clean\n")

        def which(_n):
            raise AssertionError("should not look for gitleaks")

        code, _, err = run([str(self.root), "--no-gitleaks"], which=which)
        self.assertEqual(0, code)
        self.assertNotIn("gitleaks", err)

    def test_modern_gitleaks_uses_dir_mode_and_redact(self):
        exe, log = self.make_fake("8.30.1")
        self.write("x.txt", "clean\n")
        res = run_gitleaks(self.root, Config(), which=lambda _n: exe)
        self.assertEqual("ok", res.status)
        calls = [json.loads(line) for line in log.read_text().splitlines()]
        scan_call = calls[-1]
        self.assertEqual("dir", scan_call[0])
        self.assertIn("--redact", scan_call)
        self.assertIn("--config", scan_call)
        self.assertEqual(str(self.root), scan_call[-1])
        (f,) = res.findings
        self.assertEqual(("x.txt", 7, "gitleaks:fake-rule", "gitleaks"), (f.path, f.line, f.rule, f.source))

    def test_older_gitleaks_uses_detect_no_git(self):
        exe, log = self.make_fake("8.18.4")
        res = run_gitleaks(self.root, Config(), which=lambda _n: exe)
        self.assertEqual("ok", res.status)
        scan_call = json.loads(log.read_text().splitlines()[-1])
        self.assertEqual(["detect", "--no-git", "--source", str(self.root)], scan_call[:4])

    def test_gitleaks_results_are_merged_into_cli_output_and_exit_code(self):
        exe, _ = self.make_fake()
        self.write("x.txt", "clean\n")
        code, out, _ = run([str(self.root), "--json"], which=lambda _n: exe)
        doc = json.loads(out)
        self.assertEqual(1, code)
        self.assertEqual(["gitleaks:fake-rule"], [f["rule"] for f in doc["findings"]])
        self.assertEqual("ok", doc["gitleaks"]["status"])

    def test_allow_paths_filter_gitleaks_findings(self):
        exe, _ = self.make_fake()
        self.write(".repo-scan.toml", '[allow]\npaths = ["x.txt"]\n')
        self.write("x.txt", "clean\n")
        self.assertEqual(0, run([str(self.root)], which=lambda _n: exe)[0])

    def test_gitleaks_hits_in_gitignored_files_are_dropped(self):
        exe, _ = self.make_fake()
        self.write(".gitignore", "x.txt\n")
        self.write("x.txt", "clean\n")
        self.write("y.txt", "clean\n")
        self.assertEqual(0, run([str(self.root)], which=lambda _n: exe)[0])
        self.assertEqual(1, run([str(self.root), "--no-gitignore"], which=lambda _n: exe)[0])

    def test_gitleaks_failure_is_reported_but_builtin_scan_continues(self):
        exe, _ = self.make_fake(fail=True)
        self.write("a.txt", fakes.assignment())
        code, out, err = run([str(self.root)], which=lambda _n: exe)
        self.assertEqual(1, code)
        self.assertIn("gitleaks failed", err)
        self.assertIn("secret-assignment", out)
        self.assertEqual(2, run([str(self.root), "--require-gitleaks"], which=lambda _n: exe)[0])

    def test_merge_prefers_builtin_on_same_line(self):
        from repo_scan.models import Finding

        a = Finding("f", 1, 1, "email", "email", "low", "m", "s")
        g1 = Finding("f", 1, 1, "gitleaks:x", "gitleaks", "high", "m", "s", "gitleaks")
        g2 = Finding("f", 2, 1, "gitleaks:x", "gitleaks", "high", "m", "s", "gitleaks")
        self.assertEqual([a, g2], merge([a], [g1, g2]))

    def test_install_help_mentions_official_sources(self):
        self.assertIn("https://github.com/gitleaks/gitleaks", INSTALL_HELP)
        self.assertIn("brew install gitleaks", INSTALL_HELP)

    def _config_from(self, log) -> Path:
        scan_call = json.loads(log.read_text().splitlines()[-1])
        self.assertIn("--config", scan_call)
        return Path(scan_call[scan_call.index("--config") + 1])

    def test_always_passes_bundled_config_extending_defaults(self):
        exe, log = self.make_fake()
        self.write(".gitleaks.toml", "title = \"hostile-dot\"\n")
        self.write("gitleaks.toml", "title = \"hostile-plain\"\n")
        res = run_gitleaks(self.root, Config(), which=lambda _n: exe)
        self.assertEqual("ok", res.status)
        cfg = self._config_from(log)
        self.assertTrue(cfg.is_file())
        text = cfg.read_text(encoding="utf-8")
        self.assertIn("useDefault", text)
        self.assertIn("true", text)
        self.assertNotEqual(cfg.resolve(), (self.root / ".gitleaks.toml").resolve())
        self.assertNotEqual(cfg.resolve(), (self.root / "gitleaks.toml").resolve())
        bundled = bundled_config_bytes().decode()
        self.assertIn("useDefault = true", bundled)

    def test_gitleaks_config_flag_overrides_bundled(self):
        exe, log = self.make_fake()
        custom = self.write("trusted.toml", "title = \"trusted-flag\"\n[extend]\nuseDefault = true\n")
        res = run_gitleaks(self.root, Config(), which=lambda _n: exe, config_file=str(custom))
        self.assertEqual("ok", res.status)
        self.assertEqual(custom.resolve(), self._config_from(log).resolve())

    def test_repo_scan_toml_gitleaks_config(self):
        exe, log = self.make_fake()
        custom = self.write("trusted.toml", "title = \"trusted-toml\"\n[extend]\nuseDefault = true\n")
        self.write(".repo-scan.toml", '[gitleaks]\nconfig = "trusted.toml"\n')
        self.write("x.txt", "clean\n")
        code, _, err = run([str(self.root)], which=lambda _n: exe)
        self.assertEqual(1, code, err)
        self.assertEqual(custom.resolve(), self._config_from(log).resolve())

    def test_flag_beats_repo_scan_toml_gitleaks_config(self):
        exe, log = self.make_fake()
        via_toml = self.write("from-toml.toml", "title = \"from-toml\"\n")
        via_flag = self.write("from-flag.toml", "title = \"from-flag\"\n")
        self.write(".repo-scan.toml", '[gitleaks]\nconfig = "from-toml.toml"\n')
        self.write("x.txt", "clean\n")
        run([str(self.root), "--gitleaks-config", str(via_flag)], which=lambda _n: exe)
        used = self._config_from(log).resolve()
        self.assertEqual(via_flag.resolve(), used)
        self.assertNotEqual(via_toml.resolve(), used)

    def test_gitleaks_config_env_vars_are_cleared(self):
        exe, log = self.make_fake()
        poison = self.write("poison.toml", "title = \"from-env\"\n")
        os.environ["GITLEAKS_CONFIG"] = str(poison)
        os.environ["GITLEAKS_CONFIG_TOML"] = "title = \"inline\"\n"
        envlog = Path(log).parent / "env.log"
        os.environ["FAKE_GITLEAKS_ENVLOG"] = str(envlog)
        self.addCleanup(lambda: [os.environ.pop(k, None) for k in
                                 ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML", "FAKE_GITLEAKS_ENVLOG")])
        res = run_gitleaks(self.root, Config(), which=lambda _n: exe)
        self.assertEqual("ok", res.status)
        used = self._config_from(log).resolve()
        self.assertNotEqual(used, poison.resolve())
        self.assertIn("useDefault", used.read_text(encoding="utf-8"))
        recorded = json.loads(envlog.read_text())
        self.assertIsNone(recorded["GITLEAKS_CONFIG"])
        self.assertIsNone(recorded["GITLEAKS_CONFIG_TOML"])

    def test_missing_gitleaks_config_is_an_error(self):
        exe, _ = self.make_fake()
        res = run_gitleaks(self.root, Config(), which=lambda _n: exe,
                           config_file=str(self.root / "no-such.toml"))
        self.assertEqual("error", res.status)
        self.assertIn("not found", res.detail)

    def test_unredacted_gitleaks_match_is_remasked(self):
        exe, _ = self.make_fake()
        secret = fakes.secret_value()
        os.environ["FAKE_GITLEAKS_MATCH"] = "tok=" + secret
        self.addCleanup(lambda: os.environ.pop("FAKE_GITLEAKS_MATCH", None))
        res = run_gitleaks(self.root, Config(), which=lambda _n: exe)
        self.assertEqual("ok", res.status)
        (f,) = res.findings
        self.assertNotIn(secret, f.snippet)
        self.assertIn("tok=", f.snippet)
