"""Optional integration with the user's own, official gitleaks install.

repo-scan never bundles or downloads gitleaks. It looks for ``gitleaks`` on PATH and runs it in
directory mode with ``--redact`` so raw secret values are not supposed to leave gitleaks.

It always passes ``--config`` pointing at a trusted file (a small bundled default that only does
``[extend] useDefault = true``, or a user override). That stops gitleaks auto-loading a
``.gitleaks.toml`` / ``gitleaks.toml`` from the scanned tree, which could weaken the scan. The
child process is also started with ``GITLEAKS_CONFIG`` and ``GITLEAKS_CONFIG_TOML`` unset, so those
variables cannot override the chosen file.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Mapping

from .config import Config
from .globs import path_matches
from .models import Finding, remask_untrusted_snippet

INSTALL_HELP = """\
gitleaks was not found on PATH, so only the built-in rules were used.
Install the official gitleaks (https://github.com/gitleaks/gitleaks), for example:
  macOS / Linux (Homebrew):  brew install gitleaks
  Any OS (release binaries): https://github.com/gitleaks/gitleaks/releases
Then re-run repo-scan; it will pick gitleaks up automatically. (Use --no-gitleaks to silence this note.)"""

BUNDLED_CONFIG_NAME = "gitleaks.toml"
GITLEAKS_ENV_VARS = ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML")


@dataclass
class GitleaksResult:
    status: str  # "ok" | "missing" | "error" | "disabled"
    findings: list[Finding]
    detail: str = ""
    version: str = ""


def bundled_config_bytes() -> bytes:
    return resources.files("repo_scan").joinpath(f"data/{BUNDLED_CONFIG_NAME}").read_bytes()


def child_env(base: Mapping[str, str] | None = None) -> dict[str, str]:
    """Copy the environment with gitleaks config overrides removed."""
    env = dict(os.environ if base is None else base)
    for key in GITLEAKS_ENV_VARS:
        env.pop(key, None)
    return env


def resolve_config_path(
    explicit: str | None, cfg: Config, scan_root: Path, tmpdir: Path
) -> Path:
    """Return the gitleaks config file to pass with ``--config``.

    Precedence: ``explicit`` (CLI) > ``cfg.gitleaks_config`` > the bundled default, written into
    ``tmpdir``. Relative override paths are resolved against the scanned directory, then cwd.
    """
    chosen = (explicit or cfg.gitleaks_config or "").strip()
    if chosen:
        path = Path(chosen).expanduser()
        if not path.is_absolute():
            against_root = scan_root / path
            path = against_root if against_root.is_file() else Path.cwd() / path
        if not path.is_file():
            raise FileNotFoundError(f"gitleaks config not found: {chosen}")
        return path.resolve()
    packaged = resources.files("repo_scan").joinpath(f"data/{BUNDLED_CONFIG_NAME}")
    try:
        path = Path(os.fspath(packaged))
        if path.is_file():
            return path.resolve()
    except TypeError:
        pass
    dest = tmpdir / BUNDLED_CONFIG_NAME
    dest.write_bytes(bundled_config_bytes())
    return dest


def _version(exe: str) -> tuple[int, int] | None:
    try:
        out = subprocess.run(
            [exe, "version"], capture_output=True, text=True, timeout=30, env=child_env()
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"(\d+)\.(\d+)", out)
    return (int(m.group(1)), int(m.group(2))) if m else None


def _commands(
    exe: str, root: Path, report: str, config_file: Path, version: tuple[int, int] | None
) -> list[list[str]]:
    common = [
        "--config", str(config_file),
        "--report-format", "json", "--report-path", report, "--redact", "--no-banner",
        "--exit-code", "0", "--log-level", "error",
    ]
    dir_cmd = [exe, "dir", *common, str(root)]
    detect_cmd = [exe, "detect", "--no-git", "--source", str(root), *common]
    if version is None:
        return [dir_cmd, detect_cmd]
    return [dir_cmd] if version >= (8, 19) else [detect_cmd]


def _relpath(file: str, root: Path) -> str:
    p = Path(file)
    try:
        return p.resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        return p.as_posix()


def _convert(items: list[dict], root: Path) -> list[Finding]:
    out = []
    for it in items:
        match = remask_untrusted_snippet(str(it.get("Match", "")))
        if len(match) > 160:
            match = match[:160] + "…"
        out.append(
            Finding(
                path=_relpath(str(it.get("File", "")), root),
                line=int(it.get("StartLine", 0) or 0),
                column=int(it.get("StartColumn", 0) or 0),
                rule="gitleaks:" + str(it.get("RuleID", "unknown")),
                category="gitleaks", severity="high",
                masked="[redacted by gitleaks]", snippet=match, source="gitleaks",
            )
        )
    return out


def _allowed(f: Finding, cfg: Config) -> bool:
    if any(path_matches(f.path, p) for p in cfg.allow_paths):
        return True
    rule_short = f.rule.split(":", 1)[-1]
    for e in cfg.allow_findings:
        if path_matches(f.path, e.path) and e.rule in (None, f.rule, rule_short) and e.line in (None, f.line):
            return True
    return False


def run_gitleaks(
    root: Path,
    cfg: Config,
    which=shutil.which,
    config_file: str | None = None,
) -> GitleaksResult:
    exe = which("gitleaks")
    if not exe:
        return GitleaksResult("missing", [], INSTALL_HELP)
    scan_root = root if root.is_dir() else root.parent
    version = _version(exe)
    ver_text = ".".join(map(str, version)) if version else ""
    last_err = ""
    env = child_env()
    with tempfile.TemporaryDirectory(prefix="repo-scan-") as tmp:
        try:
            cfg_path = resolve_config_path(config_file, cfg, scan_root, Path(tmp))
        except FileNotFoundError as exc:
            return GitleaksResult("error", [], str(exc), ver_text)
        report = str(Path(tmp) / "report.json")
        for cmd in _commands(exe, scan_root, report, cfg_path, version):
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env=env)
            except (OSError, subprocess.SubprocessError) as exc:
                last_err = f"could not run gitleaks: {exc}"
                continue
            rp = Path(report)
            if proc.returncode == 0 and rp.is_file():
                try:
                    items = json.loads(rp.read_text() or "[]") or []
                except json.JSONDecodeError as exc:
                    last_err = f"gitleaks report was not valid JSON: {exc}"
                    continue
                findings = [f for f in _convert(items, scan_root) if not _allowed(f, cfg)]
                return GitleaksResult("ok", findings, version=ver_text)
            stderr_lines = (proc.stderr or "").strip().splitlines()
            last_err = stderr_lines[-1] if stderr_lines else f"gitleaks exited with code {proc.returncode}"
    return GitleaksResult("error", [], last_err, ver_text)


def merge(builtin: list[Finding], extra: list[Finding]) -> list[Finding]:
    """Add gitleaks findings, skipping ones that land on a line the built-in rules already flagged."""
    covered = {(f.path, f.line) for f in builtin}
    merged = list(builtin)
    for f in extra:
        if (f.path, f.line) in covered:
            continue
        merged.append(f)
    merged.sort(key=lambda f: (f.path, f.line, f.column, f.rule))
    return merged
