"""Tests for labgate.git_checks, labgate.hooks, and labgate.cli."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

from labgate import cli
from labgate.git_checks import check_git_identity, check_git_log, check_repo
from labgate.hooks import install_pre_push_hook


def _join(*parts: str) -> str:
    return "".join(parts)


def _git(repo: Path, *args: str, env: dict[str, str] | None = None) -> None:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env=merged,
    )


def _init_repo(repo: Path, name: str = "Nirry", email: str = "labs@nirry.net") -> None:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", name)
    _git(repo, "config", "user.email", email)


class GitChecksAndHooksTests(unittest.TestCase):
    def test_clean_repo_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            (repo / "README.md").write_text("# Demo\n\nContact labs@nirry.net\n", encoding="utf-8")
            _git(repo, "add", "README.md")
            _git(repo, "commit", "-m", "init")

            res = check_repo(repo, track="track1")
            self.assertTrue(res.ok, msg=str(res.findings))
            self.assertTrue(res.git_checked)
            self.assertEqual(res.scanned_files, 1)

    def test_wrong_config_identity_and_commit_author_caught(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            bad_email = _join("someone", "@", "other-org.test")
            _init_repo(repo, name="Wrong Person", email=bad_email)
            (repo / "notes.txt").write_text("clean text\n", encoding="utf-8")
            _git(repo, "add", "notes.txt")
            _git(repo, "commit", "-m", "bad author commit")

            ident_findings = check_git_identity(repo)
            self.assertEqual(len(ident_findings), 2)
            self.assertTrue(all(f.category == "git_identity" for f in ident_findings))

            log_findings = check_git_log(repo)
            self.assertEqual(len(log_findings), 1)
            self.assertEqual(log_findings[0].category, "git_commit_identity")

            res = check_repo(repo, track="track1")
            self.assertFalse(res.ok)

    def test_github_pr_merge_identity_allowed_but_other_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            (repo / "README.md").write_text("# Demo\n\nContact labs@nirry.net\n", encoding="utf-8")
            _git(repo, "add", "README.md")
            _git(repo, "commit", "-m", "init")

            # Simulate GitHub web PR merge commit.
            gh_noreply = _join("noreply", "@", "github.com")
            _git(
                repo,
                "commit",
                "--allow-empty",
                "-m",
                "Merge pull request #1",
                env={
                    "GIT_AUTHOR_NAME": "nirry-dev",
                    "GIT_AUTHOR_EMAIL": "labs@nirry.net",
                    "GIT_COMMITTER_NAME": "GitHub",
                    "GIT_COMMITTER_EMAIL": gh_noreply,
                },
            )
            self.assertEqual(check_git_log(repo), [])

            # Simulate GitHub PR merge ref with users.noreply.github.com author.
            gh_author_email = _join("123456+nirry-dev", "@", "users.noreply.github.com")
            _git(
                repo,
                "commit",
                "--allow-empty",
                "-m",
                "Merge abc into main",
                env={
                    "GIT_AUTHOR_NAME": "Nirry Labs",
                    "GIT_AUTHOR_EMAIL": gh_author_email,
                    "GIT_COMMITTER_NAME": "GitHub",
                    "GIT_COMMITTER_EMAIL": gh_noreply,
                },
            )
            self.assertEqual(check_git_log(repo), [])

            # Non-Nirry author must still be rejected.
            bad_email = _join("someone", "@", "other-org.test")
            _git(
                repo,
                "commit",
                "--allow-empty",
                "-m",
                "bad author",
                env={
                    "GIT_AUTHOR_NAME": "Other",
                    "GIT_AUTHOR_EMAIL": bad_email,
                    "GIT_COMMITTER_NAME": "GitHub",
                    "GIT_COMMITTER_EMAIL": gh_noreply,
                },
            )
            findings = check_git_log(repo)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "git_commit_identity")

    def test_empty_repo_no_commits_handled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            res = check_repo(repo, track="track1")
            self.assertTrue(res.ok)
            self.assertEqual(res.scanned_files, 0)

    def test_install_pre_push_hook_and_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            hook_path = install_pre_push_hook(repo, track="track2", html_public=True)
            self.assertTrue(hook_path.exists())
            content = hook_path.read_text(encoding="utf-8")
            self.assertTrue(content.startswith("#!/bin/sh\n"))
            self.assertNotIn("\r\n", hook_path.read_bytes().decode("utf-8"))
            self.assertIn("--track track2 --html-public", content)
            self.assertIn("import sys", content)
            self.assertIn("import labgate.__main__", content)
            mode = os.stat(hook_path).st_mode
            if os.name == "posix":
                self.assertTrue(mode & stat.S_IXUSR)
            else:
                self.assertTrue(os.access(hook_path, os.R_OK))

    def test_install_hook_non_git_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                install_pre_push_hook(Path(tmp), track="track1")

    def test_pre_push_hook_survives_polluted_pythonpath(self) -> None:
        import shutil
        import sys

        sh_bin = shutil.which("sh")
        if not sh_bin:
            git_bin = shutil.which("git")
            if git_bin:
                candidate = Path(git_bin).resolve().parent.parent / "bin" / "sh.exe"
                if candidate.is_file():
                    sh_bin = str(candidate)
        if not sh_bin:
            self.skipTest("POSIX sh not available")

        labgate_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            # Mirror sibling ../labgate layout so fallback resolution is exercised.
            sibling = parent / "labgate"
            shutil.copytree(
                labgate_root / "labgate",
                sibling / "labgate",
                ignore=shutil.ignore_patterns("__pycache__"),
            )
            repo = parent / "demo-repo"
            repo.mkdir()
            _init_repo(repo)
            (repo / "README.md").write_text("# Demo\n\nContact labs@nirry.net\n", encoding="utf-8")
            _git(repo, "add", "README.md")
            _git(repo, "commit", "-m", "clean init")
            hook_path = install_pre_push_hook(repo, track="track1")

            env = os.environ.copy()
            env["PYTHONPATH"] = r"C:\nonexistent_dir;D:\broken_path"
            env["LABGATE_PYTHON"] = sys.executable.replace("\\", "/")
            proc = subprocess.run(
                [sh_bin, str(hook_path)],
                cwd=str(repo),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"hook failed with polluted PYTHONPATH\nstdout={proc.stdout}\nstderr={proc.stderr}",
            )

    def test_repo_does_not_scan_git_internal_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            # Place a leak-like marker inside .git only; tracked files are clean.
            leak = _join("/", "Users", "/ghost/internal")
            (repo / ".git" / "description").write_text(leak, encoding="utf-8")
            (repo / "ok.txt").write_text("all clear\n", encoding="utf-8")
            _git(repo, "add", "ok.txt")
            _git(repo, "commit", "-m", "clean")
            res = check_repo(repo, track="track1")
            self.assertTrue(res.ok, msg=str(res.findings))


class CliTests(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_check_files_exit_codes_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / "clean.txt"
            clean.write_text("labs@nirry.net\n", encoding="utf-8")
            dirty = Path(tmp) / "dirty.txt"
            dirty.write_text(_join("TRACK", "_2_", "PRIVATE", "\n"), encoding="utf-8")

            code, out, _ = self._run_cli(["check-files", str(clean)])
            self.assertEqual(code, 0)
            self.assertIn("clean", out)

            code, out, _ = self._run_cli(["check-files", str(dirty), "--json"])
            self.assertEqual(code, 1)
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["error_count"], 1)

            code, _, _ = self._run_cli(["check-files", str(dirty), "--track", "track2"])
            self.assertEqual(code, 0)

    def test_cli_usage_errors_exit_2(self) -> None:
        code, _, _ = self._run_cli(["check-files", "Z:/nonexistent_labgate_file_xyz"])
        self.assertEqual(code, 2)

        with tempfile.TemporaryDirectory() as tmp:
            code, _, _ = self._run_cli(["install-hook", tmp])
            self.assertEqual(code, 2)

        code, _, _ = self._run_cli(["unknown-subcommand"])
        self.assertEqual(code, 2)

    def test_ci_mode_ignores_working_identity_but_enforces_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            (repo / "README.md").write_text("# Demo\n\nContact labs@nirry.net\n", encoding="utf-8")
            _git(repo, "add", "README.md")
            _git(repo, "commit", "-m", "valid commit")

            bad_email = _join("ci", "@", "runner.test")
            _git(repo, "config", "user.name", "CI Runner")
            _git(repo, "config", "user.email", bad_email)

            code_ci, out_ci, _ = self._run_cli(["check-repo", str(repo), "--ci"])
            self.assertEqual(code_ci, 0, msg=out_ci)

            code_strict, _, _ = self._run_cli(["check-repo", str(repo)])
            self.assertEqual(code_strict, 1)

            _git(repo, "config", "user.name", "Wrong Person")
            (repo / "extra.txt").write_text("more clean text\n", encoding="utf-8")
            _git(repo, "add", "extra.txt")
            _git(repo, "commit", "-m", "bad commit")

            code_bad, out_bad, _ = self._run_cli(["check-repo", str(repo), "--ci"])
            self.assertEqual(code_bad, 1, msg=out_bad)
            self.assertIn("git_commit_identity", out_bad)

    def test_self_repo_passes_track1(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        res = check_repo(repo_root, track="track1", check_git=False)
        self.assertTrue(res.ok, msg=str(res.findings))
        self.assertEqual(res.warning_count, 0, msg=str(res.findings))


if __name__ == "__main__":
    unittest.main()
