"""Command-line interface: ``repo-scan PATH``."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import __version__, grok
from .config import ConfigError, load_config
from .gitleaks import GitleaksResult, merge, run_gitleaks
from .models import Finding, ScanStats
from .scanner import scan_path, visible_paths

EXIT_CLEAN, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="repo-scan",
        description="Scan a local repo for secrets, keys, seed phrases, private hosts, emails and "
        "custom deny terms before you publish it. Exit code 0 = clean, 1 = findings, 2 = error.",
    )
    p.add_argument("path", nargs="?", default=".", help="directory (or file) to scan (default: .)")
    p.add_argument("--json", action="store_true", help="machine-readable JSON on stdout")
    p.add_argument("--config", metavar="FILE", help="TOML config (default: PATH/.repo-scan.toml if present)")
    p.add_argument("--show-values", action="store_true", help="print matched values unmasked (local use only)")
    p.add_argument("--no-gitignore", action="store_true", help="also scan files ignored by .gitignore")
    p.add_argument("--max-file-size", type=int, metavar="BYTES", help="skip files larger than this")
    g = p.add_argument_group("gitleaks (optional, your own install)")
    gx = g.add_mutually_exclusive_group()
    gx.add_argument("--no-gitleaks", action="store_true", help="do not run gitleaks even if installed")
    gx.add_argument("--require-gitleaks", action="store_true", help="exit 2 if gitleaks is not on PATH")
    g.add_argument(
        "--gitleaks-config",
        metavar="FILE",
        help="trusted gitleaks config to pass with --config (default: the bundled file that "
        "extends gitleaks' built-in rules; the scanned tree's own gitleaks config is never used)",
    )
    k = p.add_argument_group("Grok review (opt-in; sends masked findings to xAI)")
    k.add_argument("--grok-review", action="store_true",
                   help=f"ask Grok to triage findings. Needs {grok.KEY_ENV} in your environment; "
                   "without both, nothing is sent")
    k.add_argument("--grok-model", metavar="NAME",
                   help=f"model name (else ${grok.MODEL_ENV}, else config [grok].model, else {grok.DEFAULT_MODEL})")
    k.add_argument("--grok-timeout", type=float, metavar="SECONDS", help="HTTP timeout (default 60)")
    p.add_argument("--version", action="version", version=f"repo-scan {__version__}")
    return p


def _render_text(
    findings: Sequence[Finding], stats: ScanStats, gl: GitleaksResult, gr: grok.GrokResult | None, show: bool
) -> str:
    out: list[str] = []
    for f in findings:
        out.append(f"{f.path}:{f.line}:{f.column}: [{f.rule}] {f.severity} ({f.category})")
        out.append(f"    value:   {f.masked}")
        out.append(f"    snippet: {f.snippet}")
    files = len({f.path for f in findings})
    out.append("")
    out.append(
        f"{len(findings)} finding(s) in {files} file(s); scanned {stats.files_scanned} file(s), "
        f"skipped {stats.files_skipped} (binary, oversized, symlink)."
        if findings
        else f"No findings. Scanned {stats.files_scanned} file(s), skipped {stats.files_skipped} "
        "(binary, oversized, symlink)."
    )
    if gl.status == "ok":
        out.append(f"gitleaks {gl.version}: ran, results merged.")
    if gr is not None and gr.status == "ok":
        out.append("")
        out.append(f"Grok review ({gr.model}, advisory only; {gr.findings_sent} finding(s) sent):")
        out.append(gr.notes)
    if not show and findings:
        out.append("Values are masked; pass --show-values to see them locally.")
    return "\n".join(out)


def main(
    argv: Sequence[str] | None = None,
    env: Mapping[str, str] | None = None,
    opener: Any = None,
    which=shutil.which,
) -> int:
    args = build_parser().parse_args(argv)
    env = os.environ if env is None else env
    err = sys.stderr

    root = Path(args.path)
    if not root.exists():
        print(f"repo-scan: path not found: {args.path}", file=err)
        return EXIT_ERROR
    try:
        cfg, cfg_path = load_config(args.config, root if root.is_dir() else root.parent)
    except ConfigError as exc:
        print(f"repo-scan: config error: {exc}", file=err)
        return EXIT_ERROR
    if args.no_gitignore:
        cfg.respect_gitignore = False
    if args.max_file_size is not None:
        cfg.max_file_size = args.max_file_size

    findings, stats = scan_path(root, cfg, show_values=args.show_values)

    # gitleaks
    if args.no_gitleaks:
        gl = GitleaksResult("disabled", [])
    else:
        gl = run_gitleaks(root, cfg, which=which, config_file=args.gitleaks_config)
        if gl.status == "missing":
            print(gl.detail, file=err)
            if args.require_gitleaks:
                return EXIT_ERROR
        elif gl.status == "error":
            print(f"repo-scan: gitleaks failed ({gl.detail}); continuing with built-in rules.", file=err)
            if args.require_gitleaks:
                return EXIT_ERROR
        else:
            # gitleaks ignores .gitignore, so drop hits in files repo-scan itself would skip.
            visible = visible_paths(root, cfg)
            findings = merge(findings, [f for f in gl.findings if f.path in visible])

    # Grok review (strictly opt-in: flag AND key)
    gr: grok.GrokResult | None = None
    run, reason = grok.should_run(args.grok_review, env)
    if args.grok_review and not run:
        print(f"repo-scan: {reason}", file=err)
        gr = grok.GrokResult("skipped", detail=reason)
    elif run:
        model = grok.resolve_model(args.grok_model, env, cfg.grok_model)
        timeout = args.grok_timeout if args.grok_timeout is not None else cfg.grok_timeout
        if findings:
            print(f"repo-scan: sending masked findings to xAI ({model}) because --grok-review and "
                  f"{grok.KEY_ENV} are set.", file=err)
        gr = grok.review(findings, env[grok.KEY_ENV].strip(), model, cfg.grok_max_findings, timeout, opener)
        if gr.status == "error":
            print(f"repo-scan: Grok review failed: {gr.detail}", file=err)
        elif gr.status == "skipped":
            print(f"repo-scan: Grok review: {gr.detail}", file=err)

    if args.json:
        doc = {
            "version": __version__,
            "path": str(args.path),
            "config": str(cfg_path) if cfg_path else None,
            "findings": [f.to_dict() for f in findings],
            "summary": {
                "findings": len(findings),
                "files_with_findings": len({f.path for f in findings}),
                "files_scanned": stats.files_scanned,
                "files_skipped": stats.files_skipped,
            },
            "gitleaks": {"status": gl.status, "version": gl.version, "detail": gl.detail if gl.status != "ok" else ""},
            "grok": gr.to_dict() if gr else {"status": "not_requested"},
        }
        print(json.dumps(doc, indent=2))
    else:
        print(_render_text(findings, stats, gl, gr, args.show_values))
    return EXIT_FINDINGS if findings else EXIT_CLEAN


if __name__ == "__main__":
    sys.exit(main())
