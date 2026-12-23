"""Command-line interface for skillguard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from skillguard import __version__
from skillguard.detectors import ALL_RULES, scan_path
from skillguard.formatters import (
    format_diff_terminal,
    format_scan_json,
    format_scan_markdown,
    format_scan_sarif,
    format_scan_terminal,
    format_verify_markdown,
    format_verify_terminal,
)
from skillguard.lockfile import create_lockfile, diff_paths, verify_lockfile
from skillguard.models import Severity
from skillguard.policy import default_policy_template, load_policy


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _write_or_print(output: str, output_path: Path | None) -> None:
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(output + "\n", encoding="utf-8")
    else:
        print(output)


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path)
    policy_path = Path(args.policy) if args.policy else None
    policy = load_policy(target, explicit_path=policy_path)

    report = scan_path(target, policy=policy, scan_all=args.all)

    out_path = Path(args.output) if args.output else None
    no_color = args.no_color or (out_path is not None)
    fmt = args.format
    if fmt == "json":
        rendered = format_scan_json(report)
    elif fmt == "sarif":
        rendered = format_scan_sarif(report)
    elif fmt == "markdown":
        rendered = format_scan_markdown(report)
    else:
        rendered = format_scan_terminal(report, no_color=no_color)

    _write_or_print(rendered, out_path)
    if out_path is not None and not args.quiet:
        print(f"Wrote {fmt} report to {out_path}", file=sys.stderr)

    fail_on: Severity | None
    if args.fail_on is not None:
        fail_on = None if args.fail_on.lower() == "none" else Severity.from_str(args.fail_on)
    elif policy.fail_on is not None:
        fail_on = policy.fail_on
    else:
        fail_on = Severity.HIGH

    return 1 if report.exceeds_threshold(fail_on) else 0


def _cmd_pin(args: argparse.Namespace) -> int:
    target = Path(args.path)
    policy_path = Path(args.policy) if args.policy else None
    out_path = Path(args.output) if args.output else None
    lock_data, written_path = create_lockfile(
        target,
        output_path=out_path,
        policy_path=policy_path,
        scan_all=args.all,
    )
    print(f"Pinned {lock_data['entry_count']} target(s) -> {written_path}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    target = Path(args.path)
    lock_path = Path(args.lockfile) if args.lockfile else None
    policy_path = Path(args.policy) if args.policy else None

    report = verify_lockfile(
        target,
        lockfile_path=lock_path,
        policy_path=policy_path,
        scan_all=args.all,
    )

    out_path = Path(args.output) if args.output else None
    no_color = args.no_color or (out_path is not None)
    if args.format == "json":
        rendered = json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
    elif args.format == "markdown":
        rendered = format_verify_markdown(report)
    else:
        rendered = format_verify_terminal(report, no_color=no_color)

    _write_or_print(rendered, out_path)

    fail_on: Severity | None
    if args.fail_on and args.fail_on.lower() == "none":
        fail_on = None
    elif args.fail_on:
        fail_on = Severity.from_str(args.fail_on)
    else:
        fail_on = Severity.MEDIUM
    return 1 if report.exceeds_threshold(fail_on) else 0


def _cmd_diff(args: argparse.Namespace) -> int:
    old_path = Path(args.old_path)
    new_path = Path(args.new_path)
    policy = load_policy(new_path, explicit_path=Path(args.policy) if args.policy else None)
    data = diff_paths(old_path, new_path, policy=policy, scan_all=args.all)

    out_path = Path(args.output) if args.output else None
    no_color = args.no_color or (out_path is not None)
    if args.format == "json":
        rendered = json.dumps(data, indent=2, ensure_ascii=False)
    else:
        rendered = format_diff_terminal(data, no_color=no_color)

    _write_or_print(rendered, out_path)

    if args.fail_on_rugpull and data["rug_pull_suspected"]:
        return 1
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        print(json.dumps([r.to_dict() for r in ALL_RULES], indent=2, ensure_ascii=False))
        return 0

    print(f"skillguard v{__version__} — Built-in Detection Rules ({len(ALL_RULES)})")
    print("-" * 76)
    for r in ALL_RULES:
        tags = ", ".join([*r.owasp_agentic, *r.cwe, *r.atlas])
        print(f"{r.rule_id}  [{r.default_severity.value.upper():8s}]  {r.name}")
        print(f"       Category : {r.category}" + (f"  |  Mapping: {tags}" if tags else ""))
        print(f"       Details  : {r.description}")
        print("")
    return 0


def _cmd_init_policy(args: argparse.Namespace) -> int:
    out = Path(args.output)
    if out.exists() and not args.force:
        print(f"Refusing to overwrite existing {out} (pass --force to overwrite).", file=sys.stderr)
        return 2
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(default_policy_template(), indent=2) + "\n", encoding="utf-8")
    print(f"Created starter policy -> {out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skillguard",
        description="Security Auditor & Rug-Pull Detector for Agent Skills, Rules & MCP Configs.",
    )
    parser.add_argument("--version", action="version", version=f"skillguard {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Audit agent skills, rules files, and MCP manifests.")
    p_scan.add_argument("path", nargs="?", default=".", help="File or directory to scan (default: .)")
    p_scan.add_argument(
        "--format",
        "-f",
        choices=("text", "json", "sarif", "markdown"),
        default="text",
        help="Output format (default: text)",
    )
    p_scan.add_argument("--output", "-o", help="Write report to a file instead of stdout")
    p_scan.add_argument(
        "--fail-on",
        default=None,
        choices=("critical", "high", "medium", "low", "info", "none"),
        help="Exit non-zero if findings meet or exceed this severity (default: policy fail_on or high)",
    )
    p_scan.add_argument("--policy", help="Path to .skillguard.json policy file")
    p_scan.add_argument("--all", action="store_true", help="Scan all text/markdown/JSON files, not just auto-discovered agent files")
    p_scan.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    p_scan.add_argument("--quiet", "-q", action="store_true", help="Suppress stderr status lines")
    p_scan.set_defaults(func=_cmd_scan)

    # pin
    p_pin = sub.add_parser("pin", help="Generate cryptographic skillguard.lock hashes to prevent rug-pulls.")
    p_pin.add_argument("path", nargs="?", default=".", help="File or directory to pin (default: .)")
    p_pin.add_argument("--output", "-o", help="Lockfile output path (default: <path>/skillguard.lock)")
    p_pin.add_argument("--policy", help="Path to .skillguard.json policy file")
    p_pin.add_argument("--all", action="store_true", help="Pin all text/markdown/JSON files")
    p_pin.set_defaults(func=_cmd_pin)

    # verify
    p_verify = sub.add_parser("verify", help="Verify skills/rules/MCP configs against skillguard.lock and flag rug-pulls.")
    p_verify.add_argument("path", nargs="?", default=".", help="Directory or file to verify (default: .)")
    p_verify.add_argument("--lockfile", "-l", help="Path to skillguard.lock (default: <path>/skillguard.lock)")
    p_verify.add_argument("--format", "-f", choices=("text", "json", "markdown"), default="text")
    p_verify.add_argument("--output", "-o", help="Write verification report to file")
    p_verify.add_argument(
        "--fail-on",
        default="medium",
        choices=("critical", "high", "medium", "low", "info", "none"),
        help="Exit non-zero if drift events meet or exceed severity (default: medium)",
    )
    p_verify.add_argument("--policy", help="Path to .skillguard.json policy file")
    p_verify.add_argument("--all", action="store_true", help="Verify all text/markdown/JSON files")
    p_verify.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    p_verify.set_defaults(func=_cmd_verify)

    # diff
    p_diff = sub.add_parser("diff", help="Security-diff two versions of a skill, rules directory, or MCP manifest.")
    p_diff.add_argument("old_path", help="Baseline file or directory")
    p_diff.add_argument("new_path", help="Updated file or directory")
    p_diff.add_argument("--format", "-f", choices=("text", "json"), default="text")
    p_diff.add_argument("--output", "-o", help="Write diff report to file")
    p_diff.add_argument("--policy", help="Path to .skillguard.json policy file")
    p_diff.add_argument("--all", action="store_true", help="Include all text/markdown/JSON files")
    p_diff.add_argument("--fail-on-rugpull", action="store_true", help="Exit 1 if rug-pull indicators are introduced")
    p_diff.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    p_diff.set_defaults(func=_cmd_diff)

    # rules
    p_rules = sub.add_parser("rules", help="List all built-in security rules and OWASP/CWE/ATLAS mappings.")
    p_rules.add_argument("--format", "-f", choices=("text", "json"), default="text")
    p_rules.set_defaults(func=_cmd_rules)

    # init-policy
    p_init = sub.add_parser("init-policy", help="Create a starter .skillguard.json policy file.")
    p_init.add_argument("--output", "-o", default=".skillguard.json", help="Destination path (default: .skillguard.json)")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing policy file")
    p_init.set_defaults(func=_cmd_init_policy)

    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (FileNotFoundError, ValueError, OSError, KeyError, TypeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
