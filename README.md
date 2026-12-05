# repo-scan

A small command-line tool that checks a local repository for things you probably don't want to
publish: secrets, private keys, seed phrases, internal hostnames and IPs, email addresses, and any
terms you list yourself (personal names, project code names, and so on). It can also run your own
[gitleaks](https://github.com/gitleaks/gitleaks) install and merge the results. An optional,
strictly opt-in step can ask Grok (xAI) to triage the findings.

It was built by a team of Grok Bot agents to make a repo safe to publish. It is a pre-publish
checklist helper, **not a replacement for a human or professional security review.**

- Python 3.11+, standard library only (no runtime dependencies).
- Everything runs locally. The only network call is the optional Grok step described below.
- Matched values are masked in all output by default.

## Install

```bash
pip install .            # from a checkout; gives you the `repo-scan` command
# or run without installing:
PYTHONPATH=src python -m repo_scan .
```

## Usage

```bash
repo-scan PATH                 # human-readable report
repo-scan PATH --json          # machine-readable
repo-scan PATH --config my.toml
repo-scan PATH --show-values   # unmask values (local terminal only)
repo-scan PATH --no-gitignore  # also scan files that .gitignore excludes
```

Exit codes: `0` clean, `1` findings, `2` usage/config error. That makes it easy to use in a
pre-publish script or CI job.

What it walks: every text file under `PATH`, honouring `.gitignore` files (including nested ones and
`!` negation). It always skips `.git`, `node_modules`, virtualenvs and caches, symlinks, binary
files, and files over 1 MiB (configurable).

Example output:

```
src/app.py:12:5: [secret-assignment] high (secret-assignment)
    value:   Qx******8k
    snippet: DB_PASSWORD = "Qx******8k"
```

### What it looks for

| Category | Rules |
| --- | --- |
| Private keys | `private-key-header` (PEM), `wif-private-key` |
| API token formats | `aws-access-key-id`, `github-token`, `gitlab-token`, `slack-token`, `slack-webhook-url`, `discord-webhook-url`, `stripe-key`, `stripe-webhook-secret`, `google-api-key`, `openai-style-key`, `xai-api-key`, `sendgrid-key`, `npm-token`, `telegram-bot-token`, `jwt` |
| Secret-looking assignments | `secret-assignment` (names like `api_key`, `password`, `token` assigned a literal value; placeholders and code expressions are ignored), `url-with-credentials` |
| Seed phrases | `seed-phrase-wordlist` (12/15/18/21/24 consecutive words from the BIP-39 English list), `seed-phrase-keyword` (a "mnemonic"/"seed phrase" label followed by a long word run) |
| Internal hosts | `private-ip` (private, link-local and shared-address ranges), `internal-hostname` (names ending in `.internal`, `.local`, `.lan`, `.corp`, `.intranet`, `.home.arpa`) |
| Emails | `email` (addresses at `example.com`, `.org`, `.net` are ignored) |
| Your own terms | `deny-term`, `deny-pattern` (from the config file) |

Built-in rules are heuristics: expect some false positives and some misses. Use the allow lists to
record known false positives.

To silence a single line, add the comment marker `repo-scan:` followed by `allow` on that line.

## Configuration

repo-scan reads `.repo-scan.toml` from the scanned directory, or the file given with `--config`.
See [`repo-scan.example.toml`](repo-scan.example.toml), which uses obviously made-up terms.

```toml
[allow]
paths = ["tests/fixtures/**"]        # skip these files (globs, ** = any depth)
patterns = ["^FAKE_[A-Z0-9_]+$"]     # regexes tested against the matched value
values = ["not-a-real-secret-value"] # exact matched values to ignore
rules = []                           # turn built-in rules off entirely
email_domains = ["acme-widgets.test"]

[[allow.findings]]                   # precise exceptions: path glob + optional rule/line
path = "docs/networking.md"
rule = "private-ip"

[deny]
terms = ["Jane Q. Example"]          # case-insensitive, whole-word
patterns = ['ACME-\d{4,}']           # regexes

[grok]
model = "grok-4.7"
```

Allow-list `paths` and `[[allow.findings]]` also filter gitleaks findings.

## gitleaks integration (optional)

If the official `gitleaks` binary is on your `PATH`, repo-scan runs it automatically and merges its
findings with its own:

- gitleaks 8.19 and newer: `gitleaks dir --config <file> --redact … <path>`
- older 8.x: `gitleaks detect --no-git --source <path> --config <file> --redact …`

repo-scan **always** passes `--config`. By default that file is a small config bundled with the
package that only extends the rules built into your gitleaks binary:

```toml
[extend]
useDefault = true
```

That means a `.gitleaks.toml` or `gitleaks.toml` inside the scanned tree is never auto-loaded, so
an untrusted tree cannot weaken the scan or (in some gitleaks versions) `extend` a URL. To use a
gitleaks config you trust, pass `--gitleaks-config FILE` or set `[gitleaks] config` in
`.repo-scan.toml` (the flag wins). Relative paths are resolved against the scanned directory.

`GITLEAKS_CONFIG` and `GITLEAKS_CONFIG_TOML` in your environment are ignored: repo-scan unsets them
in the gitleaks child process so they cannot override the chosen file. Those variables only apply
if you run gitleaks yourself, outside of repo-scan.

`--redact` asks gitleaks not to return raw secret values. repo-scan does not bundle, download or
install gitleaks. If it isn't found you get a note with install pointers and the built-in scan
still runs:

```bash
brew install gitleaks
# or download a release binary: https://github.com/gitleaks/gitleaks/releases
```

Flags: `--no-gitleaks` skips it; `--require-gitleaks` exits with code 2 if it isn't installed.

## Grok review (optional, opt-in)

> **WARNING: when this step is enabled, your masked findings leave your machine.**
> With `--grok-review` and `XAI_API_KEY` both set, repo-scan sends the following to the xAI API
> (`https://api.x.ai/v1/chat/completions`) using **your own API key**, under **your own xAI terms and
> pricing**: file paths, line numbers, rule names, categories, severities and one masked snippet
> (the matching source line) per finding.
> Matched secret values from the built-in rules are redacted before sending, and long
> random-looking tokens that no rule flagged are masked too. Findings that came from gitleaks
> rely on gitleaks `--redact` so the Match snippet should already be redacted; repo-scan also
> re-masks those snippets itself (assignment-like values and long random-looking tokens) before
> they are sent. The rest of each snippet line and the file paths are sent as-is. Do not enable
> this if paths or surrounding code are sensitive.
>
> **Nothing is sent unless you pass `--grok-review` AND have `XAI_API_KEY` set in your environment.**
> With only one of the two, repo-scan sends nothing (it says so on stderr when you passed the flag
> without a key). If there are no findings, nothing is sent either. The key is read only from the
> environment, never from files.

```bash
export XAI_API_KEY=...            # your own key
repo-scan PATH --grok-review
repo-scan PATH --grok-review --grok-model <model-name> --grok-timeout 90
```

Grok is asked, for each finding, whether it looks like a real leak or a false positive, plus a
suggested fix, and its notes are printed after the report (or under `grok` in `--json`). The notes
are advisory and generated by a language model, so check them. They never change the exit code.
Timeouts, network errors and bad responses are reported and the scan result is unaffected.

Model selection, first match wins: `--grok-model`, the `REPO_SCAN_GROK_MODEL` environment variable,
`[grok] model` in the config, then the default `grok-4.7`. Other `[grok]` settings: `max_findings`
(default 50) and `timeout` (seconds, default 60). See the xAI docs for current model names and
pricing: <https://docs.x.ai>.

## Development

```bash
pip install -e '.[test]'
python -m pytest            # or: python -m unittest discover -s tests -t .
repo-scan .                 # the repo scans itself clean
```

The tests build all fake secrets at runtime from fragments, so no secret-shaped strings sit in the
repository, and the Grok step is tested against a mocked HTTP opener (no network, no key needed).

The BIP-39 word list in `src/repo_scan/data/` comes from the
[bitcoin/bips](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt) repository (MIT
licensed), stored gzipped.

## License

MIT, see [LICENSE](LICENSE).
