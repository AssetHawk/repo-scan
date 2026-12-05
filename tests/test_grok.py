import io
import json
import urllib.error
from unittest import mock

from repo_scan import grok
from repo_scan.config import DEFAULT_MODEL, Config
from repo_scan.models import Finding
from repo_scan.scanner import scan_text

from . import fakes
from .helpers import TempRepoTest
from .test_cli import run

TEST_KEY = "test-key-" + "not-a-real-key-123"


class FakeResponse:
    def __init__(self, body: bytes):
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def ok_body(text="#1 LIKELY REAL - looks live. Fix: rotate it.\nOverall: do not publish yet.", model="grok-test"):
    return json.dumps({"model": model, "choices": [{"message": {"role": "assistant", "content": text}}]}).encode()


def mock_opener(response=None, side_effect=None):
    opener = mock.Mock()
    if side_effect is not None:
        opener.open.side_effect = side_effect
    else:
        opener.open.return_value = FakeResponse(response if response is not None else ok_body())
    return opener


def sample_findings(value=None):
    value = value or fakes.secret_value()
    return scan_text("src/app.py", "x = 1\n" + fakes.assignment(value=value), Config()), value


class OptInTests(TempRepoTest):
    """Nothing may be sent unless BOTH --grok-review and XAI_API_KEY are present."""

    def setUp(self):
        super().setUp()
        self.write("src/app.py", fakes.assignment())

    def run_cli(self, args, env):
        opener = mock_opener()
        code, out, err = run([str(self.root), "--no-gitleaks", *args], env=env, opener=opener)
        return code, out, err, opener

    def test_no_flag_and_no_key_sends_nothing(self):
        _, out, _, opener = self.run_cli([], {})
        opener.open.assert_not_called()

    def test_key_without_flag_sends_nothing(self):
        _, out, _, opener = self.run_cli([], {"XAI_API_KEY": TEST_KEY})
        opener.open.assert_not_called()

    def test_flag_without_key_sends_nothing_and_says_so(self):
        code, out, err, opener = self.run_cli(["--grok-review"], {})
        opener.open.assert_not_called()
        self.assertIn("XAI_API_KEY is not set", err)
        self.assertIn("nothing sent", err)
        self.assertEqual(1, code)  # findings still decide the exit code

    def test_flag_with_blank_key_sends_nothing(self):
        _, _, _, opener = self.run_cli(["--grok-review"], {"XAI_API_KEY": "   "})
        opener.open.assert_not_called()

    def test_no_real_network_when_not_opted_in(self):
        # TempRepoTest patches urllib.request.build_opener/urlopen to raise; a leak would fail the run.
        code, _, _ = run([str(self.root), "--no-gitleaks"], env={"XAI_API_KEY": TEST_KEY})
        self.assertEqual(1, code)

    def test_flag_and_key_sends_exactly_one_request(self):
        code, out, err, opener = self.run_cli(["--grok-review"], {"XAI_API_KEY": TEST_KEY})
        self.assertEqual(1, opener.open.call_count)
        self.assertIn("LIKELY REAL", out)
        self.assertIn("sending masked findings to xAI", err)
        self.assertEqual(1, code)

    def test_json_output_includes_grok_notes(self):
        _, out, _, _ = self.run_cli(["--grok-review", "--json"], {"XAI_API_KEY": TEST_KEY})
        doc = json.loads(out)
        self.assertEqual("ok", doc["grok"]["status"])
        self.assertIn("rotate it", doc["grok"]["notes"])
        self.assertNotIn(TEST_KEY, out)

    def test_clean_repo_sends_nothing_even_when_opted_in(self):
        (self.root / "src" / "app.py").write_text("print('hi')\n")
        _, out, _, opener = self.run_cli(["--grok-review"], {"XAI_API_KEY": TEST_KEY})
        opener.open.assert_not_called()


class PayloadTests(TempRepoTest):
    def sent_request(self, findings):
        opener = mock_opener()
        grok.review(findings, TEST_KEY, "grok-test", opener=opener)
        (req,), kwargs = opener.open.call_args
        return req, kwargs

    def test_payload_contains_no_raw_secret(self):
        findings, value = sample_findings()
        req, _ = self.sent_request(findings)
        body = req.data.decode()
        self.assertNotIn(value, body)
        payload = json.loads(body)
        text = payload["messages"][1]["content"]
        self.assertIn("path=src/app.py", text)
        self.assertIn("line=2", text)
        self.assertIn("rule=secret-assignment", text)

    def test_payload_scrubs_raw_even_if_a_snippet_were_unmasked(self):
        value = fakes.secret_value()
        leaky = Finding("a.py", 3, 1, "secret-assignment", "secret-assignment", "high", "Qx******8", 
                        f"password = {value}", raw=value)
        req, _ = self.sent_request([leaky])
        self.assertNotIn(value, req.data.decode())
        self.assertIn("[REDACTED]", req.data.decode())

    def test_payload_scrubs_stray_long_tokens(self):
        stray = "Zq8Xk2Lm9Pw4Rt7Vb1Nc5Hd3Jf6Sg0Ya"
        f = Finding("a.py", 1, 1, "email", "email", "low", "****", f"mail me {stray}", raw="unrelated")
        req, _ = self.sent_request([f])
        self.assertNotIn(stray, req.data.decode())

    def test_payload_remasks_unredacted_gitleaks_snippet(self):
        # Shorter than the 24-char scrub_long_tokens threshold, and raw is empty (as gitleaks findings are),
        # so only the dedicated remask pass should hide it.
        value = fakes.secret_value()
        leaky = Finding(
            "a.py", 3, 1, "gitleaks:generic", "gitleaks", "high",
            "[redacted by gitleaks]", f"password={value}", source="gitleaks", raw="",
        )
        req, _ = self.sent_request([leaky])
        body = req.data.decode()
        self.assertNotIn(value, body)
        self.assertIn("password=", body)

    def test_api_key_only_in_authorization_header(self):
        findings, _ = sample_findings()
        req, _ = self.sent_request(findings)
        self.assertEqual("Bearer " + TEST_KEY, req.get_header("Authorization"))
        self.assertNotIn(TEST_KEY, req.data.decode())

    def test_request_shape(self):
        findings, _ = sample_findings()
        req, kwargs = self.sent_request(findings)
        self.assertEqual("https://api.x.ai/v1/chat/completions", req.full_url)
        self.assertEqual("POST", req.get_method())
        self.assertEqual("application/json", req.get_header("Content-type"))
        payload = json.loads(req.data)
        self.assertEqual("grok-test", payload["model"])
        self.assertEqual(["system", "user"], [m["role"] for m in payload["messages"]])
        self.assertFalse(payload["stream"])
        self.assertEqual(60.0, kwargs["timeout"])

    def test_max_findings_truncates(self):
        many = [Finding("a.py", i, 1, "email", "email", "low", "****", "s") for i in range(1, 11)]
        payload, sent = grok.build_payload(many, "m", 3)
        self.assertEqual(3, sent)
        self.assertIn("showing 3", payload["messages"][1]["content"])
        self.assertNotIn("#4 ", payload["messages"][1]["content"])


class ResponseTests(TempRepoTest):
    def review(self, **opener_kw):
        findings, _ = sample_findings()
        return grok.review(findings, TEST_KEY, "grok-test", opener=mock_opener(**opener_kw))

    def test_success_parse(self):
        res = self.review()
        self.assertEqual("ok", res.status)
        self.assertEqual("grok-test", res.model)
        self.assertIn("Overall: do not publish yet.", res.notes)
        self.assertEqual(1, res.findings_sent)

    def test_http_error_is_graceful(self):
        err = urllib.error.HTTPError(grok.ENDPOINT, 401, "Unauthorized", {}, io.BytesIO(b"secret body"))
        res = self.review(side_effect=err)
        self.assertEqual("error", res.status)
        self.assertIn("HTTP 401", res.detail)
        self.assertNotIn(TEST_KEY, res.detail)

    def test_timeout_is_graceful(self):
        res = self.review(side_effect=TimeoutError("timed out"))
        self.assertEqual("error", res.status)
        self.assertIn("timed out", res.detail)

    def test_url_error_is_graceful(self):
        res = self.review(side_effect=urllib.error.URLError("name resolution failed"))
        self.assertEqual("error", res.status)
        self.assertIn("could not reach", res.detail)

    def test_malformed_responses_are_graceful(self):
        for body in (b"not json", b"{}", json.dumps({"choices": []}).encode(),
                     json.dumps({"choices": [{"message": {"content": ""}}]}).encode()):
            with self.subTest(body=body):
                self.assertEqual("error", self.review(response=body).status)

    def test_cli_survives_grok_failure(self):
        self.write("a.txt", fakes.assignment())
        opener = mock_opener(side_effect=TimeoutError())
        code, out, err = run([str(self.root), "--no-gitleaks", "--grok-review", "--json"],
                             env={"XAI_API_KEY": TEST_KEY}, opener=opener)
        self.assertEqual(1, code)
        self.assertEqual("error", json.loads(out)["grok"]["status"])
        self.assertIn("Grok review failed", err)

    def test_no_findings_means_no_request(self):
        opener = mock_opener()
        res = grok.review([], TEST_KEY, "m", opener=opener)
        self.assertEqual("skipped", res.status)
        opener.open.assert_not_called()


class ModelTests(TempRepoTest):
    def test_default_model(self):
        self.assertEqual("grok-4.7", DEFAULT_MODEL)
        self.assertEqual(DEFAULT_MODEL, grok.resolve_model(None, {}, None))

    def test_precedence_flag_env_config_default(self):
        env = {"REPO_SCAN_GROK_MODEL": "from-env"}
        self.assertEqual("from-flag", grok.resolve_model("from-flag", env, "from-config"))
        self.assertEqual("from-env", grok.resolve_model(None, env, "from-config"))
        self.assertEqual("from-config", grok.resolve_model(None, {}, "from-config"))

    def test_cli_uses_model_flag(self):
        self.write("a.txt", fakes.assignment())
        opener = mock_opener()
        run([str(self.root), "--no-gitleaks", "--grok-review", "--grok-model", "custom-model"],
            env={"XAI_API_KEY": TEST_KEY}, opener=opener)
        (req,), _ = opener.open.call_args
        self.assertEqual("custom-model", json.loads(req.data)["model"])
