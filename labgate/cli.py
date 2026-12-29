"""Command-line interface for labgate."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Optional, Sequence

from . import __version__
from .git_checks import check_repo
from .hooks import install_pre_push_hook
from .scanner import ScanResult, scan_paths


def _format_text(result: ScanResult) -> str:
    lines = []
    for finding in result.findings:
        label = "ERROR" if finding.severity == "error" else "WARN "
        lines.append(
            f"{label} [{finding.category}] {finding.location}: {finding.detail}"
        )
    if result.ok and result.warning_count == 0:
        lines.append(
            f"labgate: clean ({result.scanned_files} file(s) scanned, track={result.track})"
        )
    else:
        lines.append(
            f"labgate: {result.error_count} error(s), {result.warning_count} warning(s) "
            f"({result.scanned_files} file(s) scanned, track={result.track})"
        )
    return "\n".join(lines)


def _emit_result(result: ScanResult, *, as_json: bool) -> int:
    if as_json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        print(_format_text(result))
    return 0 if result.ok else 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="labgate",
        description=(
            "Unified zero-dependency OPSEC, metadata, Track-1/Track-2 air-gap, "
            "and Git authorship gatekeeper."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"labgate {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_files = sub.add_parser(
        "check-files", help="Scan one or more files or directories."
    )
    p_files.add_argument("paths", nargs="+", help="File or directory path(s) to scan.")
    p_files.add_argument(
        "--track",
        choices=("track1", "track2"),
        default="track1",
        help="Track air-gap policy (default: track1).",
    )
    p_files.add_argument(
        "--html-public",
        action="store_true",
        help="Enable strict public HTML checks (routes, source filenames, CLI flags, ports, env vars).",
    )
    p_files.add_argument(
        "--allow-example-emails",
        action="store_true",
        help="Allow standard example.com/org/net synthetic test email addresses.",
    )
    p_files.add_argument(
        "--allow-rfc1918",
        action="store_true",
        help="Allow RFC 1918 private and RFC 5737 TEST-NET IPv4 addresses (ignored in --html-public mode).",
    )
    p_files.add_argument(
        "--deny-list",
        default=None,
        help="Optional path to an external private deny-list file.",
    )
    p_files.add_argument(
        "--json", action="store_true", help="Output structured JSON report."
    )

    p_repo = sub.add_parser(
        "check-repo",
        help="Check repository Git authorship, commit history, tracked files, and metadata.",
    )
    p_repo.add_argument("path", help="Repository directory path.")
    p_repo.add_argument(
        "--track",
        choices=("track1", "track2"),
        default="track1",
        help="Track air-gap policy (default: track1).",
    )
    p_repo.add_argument(
        "--html-public",
        action="store_true",
        help="Enable strict public HTML checks on tracked files.",
    )
    p_repo.add_argument(
        "--allow-example-emails",
        action="store_true",
        help="Allow standard example.com/org/net synthetic test email addresses.",
    )
    p_repo.add_argument(
        "--allow-rfc1918",
        action="store_true",
        help="Allow RFC 1918 private and RFC 5737 TEST-NET IPv4 addresses (ignored in --html-public mode).",
    )
    p_repo.add_argument(
        "--deny-list",
        default=None,
        help="Optional path to an external private deny-list file.",
    )
    p_repo.add_argument(
        "--no-git-check",
        action="store_true",
        help="Skip GIT_AUTHOR_IDENT/GIT_COMMITTER_IDENT and commit log checks.",
    )
    p_repo.add_argument(
        "--ci",
        action="store_true",
        help="CI mode: enforce commit-log authorship, metadata, and OPSEC without requiring local git user.name/email config.",
    )
    p_repo.add_argument(
        "--json", action="store_true", help="Output structured JSON report."
    )

    p_hook = sub.add_parser(
        "install-hook", help="Install an executable .git/hooks/pre-push hook."
    )
    p_hook.add_argument("repo", help="Git repository directory path.")
    p_hook.add_argument(
        "--track",
        choices=("track1", "track2"),
        default="track1",
        help="Track air-gap policy enforced by the hook (default: track1).",
    )
    p_hook.add_argument(
        "--html-public",
        action="store_true",
        help="Include --html-public in the installed hook command.",
    )

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Entry point for the ``labgate`` CLI. Returns 0 clean, 1 findings, 2 usage error."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        if isinstance(code, int):
            return code
        return 2

    try:
        if args.command == "check-files":
            deny_path = Path(args.deny_list) if args.deny_list else None
            result = scan_paths(
                [Path(p) for p in args.paths],
                track=args.track,
                html_public=args.html_public,
                allow_example_emails=args.allow_example_emails,
                allow_rfc1918=args.allow_rfc1918,
                deny_list_path=deny_path,
            )
            return _emit_result(result, as_json=args.json)

        if args.command == "check-repo":
            deny_path = Path(args.deny_list) if args.deny_list else None
            result = check_repo(
                Path(args.path),
                track=args.track,
                html_public=args.html_public,
                allow_example_emails=args.allow_example_emails,
                allow_rfc1918=args.allow_rfc1918,
                deny_list_path=deny_path,
                check_git=not args.no_git_check,
                check_working_identity=not args.ci,
            )
            return _emit_result(result, as_json=args.json)

        if args.command == "install-hook":
            hook_path = install_pre_push_hook(
                Path(args.repo),
                track=args.track,
                html_public=args.html_public,
            )
            print(f"labgate: installed pre-push hook at {hook_path}")
            return 0

        print(f"labgate: unknown command {args.command!r}", file=sys.stderr)
        return 2
    except (ValueError, FileNotFoundError, OSError) as exc:
        print(f"labgate: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
