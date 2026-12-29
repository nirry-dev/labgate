"""Git authorship, commit-log, and tracked-file repository checks."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
from typing import List, Optional, Sequence

from .scanner import (
    Finding,
    ScanResult,
    load_deny_list,
    scan_file,
    scan_paths,
    validate_track,
)

EXPECTED_NAME = "Nirry"
EXPECTED_EMAIL = "labs@nirry.net"
EXPECTED_IDENT = f"{EXPECTED_NAME} <{EXPECTED_EMAIL}>"

_IDENT_PREFIX_RE = re.compile(r"^(.*\S\s+<[^>]+>)(?:\s+\d+\s+[+-]\d{4})?$")


def _run_git(
    repo_path: Path, args: Sequence[str], *, timeout: float = 15.0
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo_path), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def _strip_ident_timestamp(raw_ident: str) -> str:
    line = raw_ident.strip()
    match = _IDENT_PREFIX_RE.match(line)
    return match.group(1).strip() if match else line


def is_git_repo(repo_path: Path) -> bool:
    """Return True if ``repo_path`` is inside a Git working tree."""
    if not repo_path.is_dir():
        return False
    try:
        proc = _run_git(repo_path, ["rev-parse", "--is-inside-work-tree"])
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0 and proc.stdout.strip().lower() == "true"


def check_git_identity(
    repo_path: Path, *, expected: str = EXPECTED_IDENT
) -> List[Finding]:
    """Verify ``GIT_AUTHOR_IDENT`` and ``GIT_COMMITTER_IDENT`` match ``expected``."""
    findings: List[Finding] = []
    for var_name in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
        proc = _run_git(repo_path, ["var", var_name])
        if proc.returncode != 0:
            err_text = (proc.stderr or proc.stdout).strip() or "unknown git error"
            findings.append(
                Finding(
                    severity="error",
                    category="git_identity",
                    location=f"git:{var_name}",
                    detail=f"Unable to resolve {var_name}: {err_text}",
                    rule="git_var_missing",
                )
            )
            continue
        actual = _strip_ident_timestamp(proc.stdout)
        if actual != expected:
            findings.append(
                Finding(
                    severity="error",
                    category="git_identity",
                    location=f"git:{var_name}",
                    detail=f"{var_name} is {actual!r}; expected {expected!r}.",
                    rule="git_ident_mismatch",
                )
            )
    return findings


_GITHUB_NOREPLY_AUTHOR_RE = re.compile(
    r"^(?:Nirry|Nirry Labs|nirry-dev) <(?:\d+\+)?nirry-dev@users\.noreply\.github\.com>$"
)


def check_git_log(
    repo_path: Path, *, expected: str = EXPECTED_IDENT
) -> List[Finding]:
    """Verify every commit in history matches ``expected`` (allowing GitHub PR merges)."""
    findings: List[Finding] = []
    allowed_authors = {expected}
    gh_committer = f"GitHub <{'noreply' + '@' + 'github.com'}>"
    if expected == EXPECTED_IDENT:
        allowed_authors.add("nirry-dev <labs@nirry.net>")
    proc = _run_git(repo_path, ["log", "--format=%H|%an <%ae>|%cn <%ce>"])
    if proc.returncode != 0:
        combined = f"{proc.stdout}\n{proc.stderr}".lower()
        if "does not have any commits yet" in combined or "bad default revision" in combined:
            return findings
        findings.append(
            Finding(
                severity="error",
                category="git_commit_identity",
                location="git:log",
                detail="Failed to inspect git commit history.",
                rule="git_log_error",
            )
        )
        return findings

    for line in proc.stdout.splitlines():
        parts = line.split("|", 2)
        if len(parts) != 3:
            continue
        sha, author_id, committer_id = parts
        is_valid_author = author_id in allowed_authors or (
            expected == EXPECTED_IDENT
            and committer_id == gh_committer
            and bool(_GITHUB_NOREPLY_AUTHOR_RE.match(author_id))
        )
        is_valid_committer = committer_id == expected or (
            expected == EXPECTED_IDENT and committer_id == gh_committer
        )
        if not is_valid_author or not is_valid_committer:
            findings.append(
                Finding(
                    severity="error",
                    category="git_commit_identity",
                    location=f"git:{sha[:12]}",
                    detail=(
                        f"Commit identity mismatch: author={author_id!r}, "
                        f"committer={committer_id!r}; expected {expected!r}."
                    ),
                    rule="git_commit_ident_mismatch",
                )
            )
    return findings


def get_tracked_files(repo_path: Path) -> List[Path]:
    """Return existing tracked files in ``repo_path``, never including ``.git/``."""
    proc = subprocess.run(
        ["git", "-C", str(repo_path), "ls-files", "-z"],
        capture_output=True,
        timeout=15.0,
        check=False,
    )
    if proc.returncode != 0:
        return []
    files: List[Path] = []
    for raw_entry in proc.stdout.split(b"\x00"):
        if not raw_entry:
            continue
        rel_str = raw_entry.decode("utf-8", errors="surrogateescape")
        # Defensive guard against any path segment inside .git
        parts = Path(rel_str).parts
        if ".git" in parts:
            continue
        full = repo_path / rel_str
        if full.is_file() or os.path.islink(full):
            files.append(full)
    return sorted(files)


def check_repo(
    repo_path: Path,
    *,
    track: str = "track1",
    html_public: bool = False,
    allow_example_emails: bool = False,
    allow_rfc1918: bool = False,
    deny_list_path: Optional[Path] = None,
    check_git: bool = True,
    check_working_identity: bool = True,
    expected_identity: str = EXPECTED_IDENT,
) -> ScanResult:
    """Run git authorship, metadata, OPSEC, deny-list, and track checks on a repo."""
    norm_track = validate_track(track)
    target = Path(repo_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Repository path does not exist: {target}")
    if not target.is_dir():
        raise ValueError(f"Repository path is not a directory: {target}")

    if not is_git_repo(target):
        return scan_paths(
            [target],
            track=norm_track,
            html_public=html_public,
            allow_example_emails=allow_example_emails,
            allow_rfc1918=allow_rfc1918,
            deny_list_path=deny_list_path,
        )

    deny = load_deny_list(deny_list_path)
    result = ScanResult(track=norm_track, git_checked=check_git)

    if check_git:
        if check_working_identity:
            result.findings.extend(check_git_identity(target, expected=expected_identity))
        result.findings.extend(check_git_log(target, expected=expected_identity))

    for fpath in get_tracked_files(target):
        rel = fpath.relative_to(target).as_posix()
        result.scanned_files += 1
        result.findings.extend(
            scan_file(
                fpath,
                display_path=rel,
                track=norm_track,
                html_public=html_public,
                allow_example_emails=allow_example_emails,
                allow_rfc1918=allow_rfc1918,
                deny_list=deny,
            )
        )

    return result
