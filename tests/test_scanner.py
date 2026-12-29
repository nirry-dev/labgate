"""Tests for labgate.scanner."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from labgate.scanner import (
    extract_html_text,
    is_forbidden_filename,
    load_deny_list,
    scan_file,
    scan_html_text,
    scan_paths,
    scan_text,
)


def _join(*parts: str) -> str:
    return "".join(parts)


class ScannerOpsecTests(unittest.TestCase):
    def test_clean_text_passes(self) -> None:
        text = "Contact labs@nirry.net or requests@nirry.net. Version 1.2.3."
        findings = scan_text(text, "doc.md")
        self.assertEqual(findings, [])

    def test_home_folder_paths_detected(self) -> None:
        samples = [
            _join("path = ", "/", "Users", "/alice/project"),
            _join("path = ", "/", "home", "/bob/work"),
            _join("tmp = ", "/", "private/var/folders", "/xx/yy"),
            _join("win = ", "C:\\", "Users", "\\alice\\docs"),
            _join("win_json = ", "C:\\\\", "Users", "\\\\alice\\\\docs"),
            _join("win_fwd = ", "C:/", "Users", "/alice/docs"),
            _join("tilde = ", "~", "/.config/app"),
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                findings = scan_text(sample, "sample.txt")
                cats = {f.category for f in findings}
                self.assertIn("local_home_path", cats)

    def test_ipv4_detection_and_invalid_octet_exclusion(self) -> None:
        bad = _join("192", ".", "168", ".", "1", ".", "10")
        findings = scan_text(f"host={bad}", "cfg.txt")
        self.assertEqual([f.category for f in findings], ["ip_address"])

        # Out-of-range octet tuple is not a valid IPv4 address.
        not_ip = _join("999", ".", "300", ".", "1", ".", "2")
        self.assertEqual(scan_text(f"id={not_ip}", "cfg.txt"), [])

    def test_allow_rfc1918_and_testnet_flag(self) -> None:
        rfc1918_a = _join("10", ".", "0", ".", "0", ".", "5")
        rfc1918_b = _join("172", ".", "16", ".", "4", ".", "1")
        rfc1918_c = _join("192", ".", "168", ".", "1", ".", "10")
        testnet = _join("198", ".", "51", ".", "100", ".", "7")
        public_ip = _join("8", ".", "8", ".", "8", ".", "8")

        for addr in (rfc1918_a, rfc1918_b, rfc1918_c, testnet):
            with self.subTest(addr=addr):
                # Default strict mode rejects private/test-net IPs.
                self.assertEqual(
                    [f.category for f in scan_text(f"host={addr}", "doc.md")],
                    ["ip_address"],
                )
                # Opt-in flag permits them outside html_public mode.
                self.assertEqual(
                    scan_text(f"host={addr}", "doc.md", allow_rfc1918=True),
                    [],
                )
                # Strict public HTML mode still rejects them.
                self.assertEqual(
                    [
                        f.category
                        for f in scan_text(
                            f"<p>{addr}</p>", "p.html", html_public=True, allow_rfc1918=True
                        )
                    ],
                    ["ip_address"],
                )

        # Public IPs remain blocked even with allow_rfc1918=True.
        self.assertEqual(
            [f.category for f in scan_text(f"dns={public_ip}", "doc.md", allow_rfc1918=True)],
            ["ip_address"],
        )

    def test_mdns_local_hostname_and_code_skip(self) -> None:
        host = _join("buildbox", ".", "local")
        findings = scan_text(f"ssh {host}", "notes.md")
        self.assertIn("local_hostname", {f.category for f in findings})

        # Python threading.local reference must not false-positive.
        code = _join("storage = threading", ".", "local()")
        self.assertEqual(scan_text(code, "app.py"), [])

    def test_email_rules_and_example_flag(self) -> None:
        personal = _join("dev", "@", "personal-mail.org")
        self.assertIn(
            "email_address",
            {f.category for f in scan_text(personal, "a.txt")},
        )

        # Public Nirry addresses are always permitted.
        self.assertEqual(
            scan_text("labs@nirry.net requests@nirry.net", "a.txt"), []
        )

        # example.com is blocked unless allow_example_emails=True.
        ex = _join("tester", "@", "example", ".com")
        self.assertIn(
            "email_address",
            {f.category for f in scan_text(ex, "t.json")},
        )
        self.assertEqual(
            scan_text(ex, "t.json", allow_example_emails=True),
            [],
        )

        ex_sub = _join("ci", "@", "mail.example", ".org")
        self.assertEqual(
            scan_text(ex_sub, "t.json", allow_example_emails=True),
            [],
        )

    def test_secret_tokens_detected(self) -> None:
        secrets = [
            _join("sk", "-", "ant-abcdefghijklmnop"),
            _join("ghp", "_", "1234567890abcdef"),
            _join("github_pat", "_", "1234567890abcdef"),
            _join("AKIA", "0123456789ABCDEF"),
            _join("xoxb", "-", "12345678-abcdefgh"),
            _join("AIza", "0123456789abcdefghijklm"),
            _join("-----BEGIN ", "RSA PRIVATE KEY", "-----"),
        ]
        for token in secrets:
            with self.subTest(prefix=token[:6]):
                findings = scan_text(f"val={token}", "secret.txt")
                self.assertIn("secret_token", {f.category for f in findings})

    def test_svg_editor_metadata_detected(self) -> None:
        svg = _join("<svg inkscape:", "export-filename", '="out.png"></svg>')
        self.assertIn(
            "svg_editor_metadata", {f.category for f in scan_text(svg, "fig.svg")}
        )

    def test_terminology_warning_is_warning_only(self) -> None:
        phrase = _join("Variational", " Free ", "Energy")
        findings = scan_text(f"Heuristic {phrase} score", "paper.md")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "warning")
        self.assertEqual(findings[0].category, "terminology_review")

    def test_forbidden_filenames(self) -> None:
        for bad in (
            "server.key",
            "runner.token",
            "clients.json",
            "CLIENTS.JSON",
            ".env",
            ".ENV",
            ".env.local",
            ".DS_Store",
            ".ds_store",
            "Thumbs.db",
            "THUMBS.DB",
            "._artifact",
        ):
            with self.subTest(name=bad):
                self.assertIsNotNone(is_forbidden_filename(bad))

        for ok in ("README.md", ".env.example", "config.json", "notes.txt"):
            with self.subTest(name=ok):
                self.assertIsNone(is_forbidden_filename(ok))

    def test_forbidden_key_file_content_not_echoed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_path = Path(tmp) / "door.key"
            secret = _join("sk", "-", "shouldneverbeprinted123")
            key_path.write_text(secret, encoding="utf-8")
            findings = scan_file(key_path)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "forbidden_filename")
            self.assertNotIn(secret, findings[0].detail)

    def test_windows_unc_and_extended_symlink_targets_flagged(self) -> None:
        for target in (r"\\server\share\file.txt", r"\\?\C:\secret\file.txt", "//server/share/file.txt"):
            with self.subTest(target=target):
                with (
                    mock.patch("labgate.scanner.os.path.islink", return_value=True),
                    mock.patch("labgate.scanner.os.readlink", return_value=target),
                ):
                    findings = scan_file(Path("link.txt"))
                self.assertEqual([f.category for f in findings], ["absolute_symlink"])

    def test_deny_list_masks_matched_entry(self) -> None:
        needle = _join("super", "secret", "handle", "99")
        with tempfile.TemporaryDirectory() as tmp:
            deny_file = Path(tmp) / "deny.txt"
            deny_file.write_text(f"# comment line\n\n{needle}\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"NIRRY_SITE_DENY": str(deny_file)}):
                loaded = load_deny_list()
            self.assertEqual(loaded, [needle])

            text = f"Mentioning {needle.upper()} in text"
            findings = scan_text(text, "page.html", deny_list=loaded)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "private_deny_list")
            self.assertNotIn(needle.lower(), findings[0].detail.lower())

    def test_deny_list_in_scan_paths_binary_file(self) -> None:
        needle = _join("priv", "marker", "77")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            deny_file = root / "deny.txt"
            deny_file.write_text(needle + "\n", encoding="utf-8")
            blob = root / "data.bin"
            blob.write_bytes(b"\x00\x01" + needle.encode("utf-8") + b"\x02")
            res = scan_paths([blob], deny_list_path=deny_file)
            self.assertFalse(res.ok)
            self.assertEqual(res.findings[0].category, "private_deny_list")
            self.assertNotIn(needle, res.findings[0].detail)


class ScannerHtmlPublicTests(unittest.TestCase):
    def test_html_strips_style_and_script_but_keeps_json_ld_and_lines(self) -> None:
        html = "\n".join(
            [
                "<html>",
                "<style>",
                "--fg: #111;",
                "</style>",
                "<script>const x = '/v1/hidden';</script>",
                '<script type="application/json">{"route": "/api/leak"}</script>',
                "</html>",
            ]
        )
        extracted = extract_html_text(html)
        self.assertEqual(len(extracted.splitlines()), len(html.splitlines()))
        self.assertNotIn("/v1/hidden", extracted)
        self.assertIn("/api/leak", extracted)

        findings = scan_html_text(html, "index.html")
        route_findings = [f for f in findings if f.category == "internal_route"]
        self.assertEqual(len(route_findings), 1)
        self.assertTrue(route_findings[0].location.endswith(":6"))

    def test_html_strict_rules_and_css_var_exclusion(self) -> None:
        html = "\n".join(
            [
                '<div style="color: var(--accent-color); --jv-gap: 8px;">ok</div>',
                "<p>Use --debug-mode against /v1/chat on port 8080</p>",
                "<p>Inspect helper.py and MY_SECRET_FLAG</p>",
                "<p>See publish-check.py for guidance.</p>",
            ]
        )
        findings = scan_html_text(html, "page.html")
        cats = {f.category for f in findings}
        self.assertIn("cli_flag", cats)
        self.assertIn("internal_route", cats)
        self.assertIn("port_number", cats)
        self.assertIn("source_filename", cats)
        self.assertIn("env_var", cats)

        # Ensure CSS custom properties did not trigger cli_flag.
        flag_details = [f.detail for f in findings if f.category == "cli_flag"]
        self.assertEqual(len(flag_details), 1)
        self.assertIn("--debug-mode", flag_details[0])

        # Ensure publish-check.py is allowed.
        src_details = [f.detail for f in findings if f.category == "source_filename"]
        self.assertEqual(len(src_details), 1)
        self.assertIn("helper.py", src_details[0])


class ScannerTrackAirgapTests(unittest.TestCase):
    def test_track2_markers_blocked_in_track1_allowed_in_track2(self) -> None:
        markers = [
            _join("parish", ".", "study_spine"),
            _join("lype", "-jepa-", "lab"),
            _join("wt-lype-", "society-", "track2"),
            _join("antinuous", "_cloud_", "suite"),
            _join("[B", "P1: note]"),
            _join("[L", "P1: note]"),
            _join("TRACK", "_2_", "PRIVATE"),
        ]
        for marker in markers:
            with self.subTest(marker_len=len(marker)):
                t1 = scan_text(marker, "note.md", track="track1")
                self.assertIn("track_airgap", {f.category for f in t1})

                t2 = scan_text(marker, "note.md", track="track2")
                self.assertNotIn("track_airgap", {f.category for f in t2})

    def test_invalid_track_raises(self) -> None:
        with self.assertRaises(ValueError):
            scan_text("hello", "a.txt", track="track3")


if __name__ == "__main__":
    unittest.main()
