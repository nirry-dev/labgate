"""Git hook installer for labgate pre-push enforcement."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess
from typing import Union

from .git_checks import is_git_repo
from .scanner import validate_track


def _resolve_hooks_dir(repo_path: Path) -> Path:
    proc = subprocess.run(
        ["git", "-C", str(repo_path), "rev-parse", "--git-path", "hooks"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10.0,
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(f"Unable to locate git hooks directory for {repo_path}")
    raw = proc.stdout.strip()
    hooks_path = Path(raw)
    if not hooks_path.is_absolute():
        hooks_path = (repo_path / hooks_path).resolve()
    return hooks_path


def render_pre_push_hook(*, track: str = "track1", html_public: bool = False) -> str:
    """Render a portable POSIX sh pre-push hook script invoking ``labgate``."""
    norm_track = validate_track(track)
    extra_flag = " --html-public" if html_public else ""
    lines = [
        "#!/bin/sh",
        f"# labgate pre-push hook (track: {norm_track})",
        "set -eu",
        "",
        "REPO_ROOT=$(git rev-parse --show-toplevel)",
        'PY_BIN="${LABGATE_PYTHON:-}"',
        'if [ -z "$PY_BIN" ]; then',
        "  for cand in python3 python; do",
        '    if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import sys" >/dev/null 2>&1; then',
        '      PY_BIN="$cand"',
        "      break",
        "    fi",
        "  done",
        '  if [ -z "$PY_BIN" ]; then',
        '    echo "labgate: python interpreter not found" >&2',
        "    exit 2",
        "  fi",
        "fi",
        "",
        'if ! "$PY_BIN" -c "import labgate.__main__" >/dev/null 2>&1; then',
        '  if PYTHONPATH="" "$PY_BIN" -c "import labgate.__main__" >/dev/null 2>&1; then',
        "    unset PYTHONPATH",
        '  elif [ -f "$REPO_ROOT/labgate/__main__.py" ]; then',
        '    PYTHONPATH="$REPO_ROOT"',
        "    export PYTHONPATH",
        '  elif [ -f "$REPO_ROOT/../labgate/labgate/__main__.py" ]; then',
        '    PYTHONPATH="$REPO_ROOT/../labgate"',
        "    export PYTHONPATH",
        "  fi",
        "fi",
        "",
        f'exec "$PY_BIN" -m labgate check-repo "$REPO_ROOT" --track {norm_track}{extra_flag}',
        "",
    ]
    return "\n".join(lines)


def install_pre_push_hook(
    repo_path: Union[str, Path],
    track: str = "track1",
    *,
    html_public: bool = False,
) -> Path:
    """Write an executable ``.git/hooks/pre-push`` hook into ``repo_path``."""
    norm_track = validate_track(track)
    target = Path(repo_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Repository path does not exist: {target}")
    if not is_git_repo(target):
        raise ValueError(f"Target path is not a git repository: {target}")

    hooks_dir = _resolve_hooks_dir(target)
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-push"
    content = render_pre_push_hook(track=norm_track, html_public=html_public)
    # Write strictly with LF line endings for POSIX /bin/sh compatibility.
    with hook_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)

    mode = os.stat(hook_path).st_mode
    os.chmod(hook_path, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path
