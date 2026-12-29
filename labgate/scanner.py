"""OPSEC, strict public-HTML, deny-list, and Track-1/Track-2 air-gap scanner."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import ipaddress
import os
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

VALID_TRACKS: Tuple[str, ...] = ("track1", "track2")

ALLOWED_EMAILS: Set[str] = {
    "labs@nirry.net",
    "requests@nirry.net",
    "info@nirry.net",
}
ALLOWED_SYNTHETIC_HOME_PREFIXES: Tuple[str, ...] = (
    "/home/grader",
)
EXAMPLE_EMAIL_DOMAINS: Tuple[str, ...] = (
    "example.com",
    "example.org",
    "example.net",
)
ALLOWED_HTML_SOURCE_NAMES: Set[str] = {
    "publish-check.py",
}

FORBIDDEN_EXACT_FILENAMES: Set[str] = {
    "clients.json",
    ".env",
    ".DS_Store",
    "Thumbs.db",
}
_FORBIDDEN_EXACT_FILENAMES_LOWER: Set[str] = {name.lower() for name in FORBIDDEN_EXACT_FILENAMES}
FORBIDDEN_SUFFIXES: Tuple[str, ...] = (
    ".key",
    ".token",
)
ALLOWED_ENV_EXAMPLES: Set[str] = {
    ".env.example",
    ".env.sample",
    ".env.template",
}

_LOCAL_HOME_PATH_RE = re.compile(
    "|".join(
        (
            r"/" + r"Users/",
            r"/" + r"home/",
            r"/" + r"private/var/folders/",
            r"[A-Za-z]:\\\\" + r"Users\\\\",
            r"[A-Za-z]:\\" + r"Users\\",
            r"[A-Za-z]:/" + r"Users/",
            r"(?<![A-Za-z0-9_])~" + r"/",
        )
    )
)

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MDNS_LOCAL_RE = re.compile(r"(?<![A-Za-z0-9_])\b([A-Za-z0-9-]+)\.local\b")
_MDNS_CODE_SKIP_PREFIXES: Set[str] = {
    "threading",
    "_thread",
    "self",
    "cls",
    "ctx",
    "app",
    "state",
    "storage",
    "thread",
    "werkzeug",
}

_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")

_SECRET_RE = re.compile(
    "|".join(
        (
            r"\b" + "sk" + r"-[A-Za-z0-9_-]{8,}",
            r"\b" + "ghp" + r"_[A-Za-z0-9]{8,}",
            r"\b" + "github_pat" + r"_[A-Za-z0-9_]{12,}",
            r"\b" + "AKIA" + r"[0-9A-Z]{12,}",
            r"\b" + "xox" + r"[bp]-[A-Za-z0-9-]{8,}",
            r"\b" + "AIza" + r"[0-9A-Za-z_-]{20,}",
            r"-----BEGIN [A-Z ]*" + "PRIVATE KEY" + r"-----",
        )
    )
)

_SVG_EDITOR_ATTR_RE = re.compile(r"(inkscape:export-filename|sodipodi:docname)\s*=")
_TERMINOLOGY_VFE_RE = re.compile(
    r"\b" + "variational" + r"\s+" + "free" + r"\s+" + "energy" + r"\b",
    re.IGNORECASE,
)

# Strict public HTML rules (aligned with nirry-site publish-check).
_INTERNAL_ROUTE_RE = re.compile(r"(?<![\w.])/(v1|api|mcp)(/[\w./-]*)?(?![\w])")
_SOURCE_FILENAME_RE = re.compile(
    r"\b[\w-]+\.(py|swift|mjs|cjs|ts|sh|ps1|plist|toml|conf|ini)\b"
)
_CLI_FLAG_RE = re.compile(r"(?<![\w-])--[a-z][a-z0-9]*(-[a-z0-9]+)*(?==|\b)")
_CSS_VAR_RE = re.compile(
    r"var\(--|--[a-z][\w-]*\s*:|--jv-|--fg|--bg|--line|--muted|--accent"
)
_PORT_RE = re.compile(r"(?i)\bport\s*(\+\s*)?\d{1,5}\b|(?<![\"\d\w]):\d{4,5}\b")
_ENV_VAR_RE = re.compile(r"\b[A-Z][A-Z0-9]+_[A-Z0-9_]{2,}\b")

# Track-2 internal markers that must not appear in Track-1 repositories.
_TRACK2_MARKERS: Tuple[Tuple[str, str], ...] = (
    ("parish_study_spine", "parish" + "." + "study_spine"),
    ("lype_jepa_lab", "lype" + "-jepa-" + "lab"),
    ("wt_lype_society_track2", "wt-lype-" + "society-" + "track2"),
    ("cloud_suite_marker", "antinuous" + "_cloud_" + "suite"),
    ("bp1_tag", "[B" + "P1:"),
    ("lp1_tag", "[L" + "P1:"),
    ("track2_private_flag", "TRACK" + "_2_" + "PRIVATE"),
)

_BINARY_EXTS: Set[str] = {
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".tiff",
    ".tif",
    ".bmp",
    ".ico",
    ".zip",
    ".gz",
    ".tar",
    ".xz",
    ".bz2",
    ".7z",
    ".whl",
    ".pyc",
    ".pyo",
    ".so",
    ".dll",
    ".dylib",
    ".exe",
    ".bin",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".mp3",
    ".mp4",
    ".wav",
    ".mov",
    ".sqlite",
    ".db",
}

_STYLE_TAG_RE = re.compile(r"<style\b.*?</style>", re.DOTALL | re.IGNORECASE)
_SCRIPT_TAG_RE = re.compile(
    r"<script\b([^>]*)>.*?</script>", re.DOTALL | re.IGNORECASE
)
_JSON_SCRIPT_TYPE_RE = re.compile(
    r"""type\s*=\s*["']application/json["']""", re.IGNORECASE
)


@dataclass(frozen=True)
class Finding:
    """Single gate finding reported by any scanner check."""

    severity: str  # "error" | "warning"
    category: str
    location: str
    detail: str
    rule: str = ""

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


@dataclass
class ScanResult:
    """Aggregated scan output across files and optional repository checks."""

    findings: List[Finding] = field(default_factory=list)
    scanned_files: int = 0
    track: str = "track1"
    git_checked: bool = False

    @property
    def error_count(self) -> int:
        return sum(1 for item in self.findings if item.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for item in self.findings if item.severity == "warning")

    @property
    def ok(self) -> bool:
        return self.error_count == 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "track": self.track,
            "scanned_files": self.scanned_files,
            "git_checked": self.git_checked,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "findings": [item.to_dict() for item in self.findings],
        }


def default_deny_list_path() -> Path:
    """Resolve the default external deny-list path from env or user config."""
    env_path = os.environ.get("NIRRY_SITE_DENY")
    if env_path:
        return Path(env_path)
    return Path.home() / ".config" / "nirry-site" / "deny.txt"


def load_deny_list(path: Optional[Path] = None) -> List[str]:
    """Load non-empty, non-comment entries from an external deny-list file."""
    target = Path(path) if path is not None else default_deny_list_path()
    try:
        raw = target.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except OSError:
        return []
    return [
        line.strip()
        for line in raw.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def validate_track(track: str) -> str:
    """Validate and normalize the repository track name."""
    norm = track.strip().lower()
    if norm not in VALID_TRACKS:
        raise ValueError(
            f"Invalid track {track!r}; expected one of: {', '.join(VALID_TRACKS)}."
        )
    return norm


def is_forbidden_filename(name: str) -> Optional[str]:
    """Return a reason string if ``name`` is a forbidden key/env/junk filename."""
    low = name.lower()
    if low in _FORBIDDEN_EXACT_FILENAMES_LOWER:
        return f"Forbidden filename '{name}' must not be committed or published."
    if low.startswith(".env.") and low not in ALLOWED_ENV_EXAMPLES:
        return f"Environment file '{name}' may contain secrets and is forbidden."
    if low.startswith("._"):
        return f"OS metadata file '{name}' must be stripped before release."
    for suffix in FORBIDDEN_SUFFIXES:
        if low.endswith(suffix):
            return f"Credential/key file '{name}' (*{suffix}) is forbidden."
    return None


_ALLOWED_RFC1918_AND_TESTNET_NETWORKS = (
    ipaddress.IPv4Network((0x0A000000, 8)),
    ipaddress.IPv4Network((0xAC100000, 12)),
    ipaddress.IPv4Network((0xC0A80000, 16)),
    ipaddress.IPv4Network((0xC0000200, 24)),
    ipaddress.IPv4Network((0xC6336400, 24)),
    ipaddress.IPv4Network((0xCB007100, 24)),
)


def _is_valid_ipv4(candidate: str) -> bool:
    parts = candidate.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit():
            return False
        if int(part) > 255:
            return False
    return True


def _is_rfc1918_or_testnet_ipv4(candidate: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(candidate)
    except ValueError:
        return False
    return any(addr in net for net in _ALLOWED_RFC1918_AND_TESTNET_NETWORKS)


def _is_allowed_email(email: str, *, allow_example_emails: bool) -> bool:
    low = email.lower()
    if low in ALLOWED_EMAILS:
        return True
    if allow_example_emails and "@" in low:
        domain = low.rsplit("@", 1)[1]
        for allowed_domain in EXAMPLE_EMAIL_DOMAINS:
            if domain == allowed_domain or domain.endswith("." + allowed_domain):
                return True
    return False


def _is_local_host_match(line: str, match: re.Match[str]) -> bool:
    prefix = match.group(1).lower()
    if prefix in _MDNS_CODE_SKIP_PREFIXES:
        return False
    # Skip attribute access like foo.bar.local
    if match.start() > 0 and line[match.start() - 1] == ".":
        return False
    return True


def _preserve_newlines(match: re.Match[str]) -> str:
    return "\n" * match.group(0).count("\n")


def extract_html_text(html: str) -> str:
    """Strip ``<style>`` and non-JSON ``<script>`` blocks while keeping line numbers."""
    stripped = _STYLE_TAG_RE.sub(_preserve_newlines, html)

    def _keep_or_blank(match: re.Match[str]) -> str:
        attrs = match.group(1)
        if _JSON_SCRIPT_TYPE_RE.search(attrs):
            return match.group(0)
        return _preserve_newlines(match)

    return _SCRIPT_TAG_RE.sub(_keep_or_blank, stripped)


def contains_local_path(value: str) -> bool:
    """Return True if ``value`` contains a local home-folder or user path."""
    return bool(_LOCAL_HOME_PATH_RE.search(value))


def scan_text(
    text: str,
    location: str,
    *,
    track: str = "track1",
    html_public: bool = False,
    allow_example_emails: bool = False,
    allow_rfc1918: bool = False,
    deny_list: Sequence[str] = (),
    allow_source_names: Optional[Set[str]] = None,
) -> List[Finding]:
    """Scan UTF-8 text content for OPSEC, HTML-public, deny-list, and track findings."""
    norm_track = validate_track(track)
    body = extract_html_text(text) if html_public else text
    allowed_sources = (
        allow_source_names
        if allow_source_names is not None
        else ALLOWED_HTML_SOURCE_NAMES
    )
    deny_lower = [entry.lower() for entry in deny_list if entry]
    findings: List[Finding] = []

    for line_no, line in enumerate(body.splitlines(), start=1):
        loc = f"{location}:{line_no}"

        for match in _LOCAL_HOME_PATH_RE.finditer(line):
            rest = line[match.start() :]
            if not html_public and any(
                rest.startswith(prefix)
                and (
                    len(rest) == len(prefix)
                    or rest[len(prefix)] in ("/", ":", "\\", "\n", "\r", '"', "'", " ", "\t", ")", "]", "}", ",")
                )
                for prefix in ALLOWED_SYNTHETIC_HOME_PREFIXES
            ):
                continue
            findings.append(
                Finding(
                    severity="error",
                    category="local_home_path",
                    location=loc,
                    detail=f"Local home-folder path detected ({match.group(0)!r}).",
                    rule="home_path",
                )
            )

        for match in _IPV4_RE.finditer(line):
            cand = match.group(0)
            if not html_public and cand == "127.0.0.1":
                continue
            if _is_valid_ipv4(cand):
                if (
                    allow_rfc1918
                    and not html_public
                    and _is_rfc1918_or_testnet_ipv4(cand)
                ):
                    continue
                findings.append(
                    Finding(
                        severity="error",
                        category="ip_address",
                        location=loc,
                        detail=f"IPv4 address detected ({cand!r}).",
                        rule="ipv4",
                    )
                )

        for match in _MDNS_LOCAL_RE.finditer(line):
            if _is_local_host_match(line, match):
                findings.append(
                    Finding(
                        severity="error",
                        category="local_hostname",
                        location=loc,
                        detail=f"Local mDNS hostname detected ({match.group(0)!r}).",
                        rule="mdns_local",
                    )
                )

        for match in _EMAIL_RE.finditer(line):
            addr = match.group(0)
            if not _is_allowed_email(addr, allow_example_emails=allow_example_emails):
                findings.append(
                    Finding(
                        severity="error",
                        category="email_address",
                        location=loc,
                        detail=f"Non-allowed email address detected ({addr!r}).",
                        rule="email",
                    )
                )

        for match in _SECRET_RE.finditer(line):
            prefix = match.group(0)[:6]
            findings.append(
                Finding(
                    severity="error",
                    category="secret_token",
                    location=loc,
                    detail=f"Potential secret or private key detected (prefix {prefix!r}).",
                    rule="secret",
                )
            )

        if _SVG_EDITOR_ATTR_RE.search(line):
            findings.append(
                Finding(
                    severity="error",
                    category="svg_editor_metadata",
                    location=loc,
                    detail="SVG editor local path metadata attribute detected.",
                    rule="svg_metadata",
                )
            )

        if _TERMINOLOGY_VFE_RE.search(line):
            findings.append(
                Finding(
                    severity="warning",
                    category="terminology_review",
                    location=loc,
                    detail="Verify terminology: avoid labeling heuristic scores as thermodynamic free energy.",
                    rule="terminology_vfe",
                )
            )

        if html_public:
            for match in _INTERNAL_ROUTE_RE.finditer(line):
                findings.append(
                    Finding(
                        severity="error",
                        category="internal_route",
                        location=loc,
                        detail=f"Internal route exposed in public HTML ({match.group(0)!r}).",
                        rule="internal_route",
                    )
                )

            for match in _SOURCE_FILENAME_RE.finditer(line):
                fname = match.group(0)
                if fname not in allowed_sources:
                    findings.append(
                        Finding(
                            severity="error",
                            category="source_filename",
                            location=loc,
                            detail=f"Source filename exposed in public HTML ({fname!r}).",
                            rule="source_filename",
                        )
                    )

            for match in _CLI_FLAG_RE.finditer(line):
                window = line[max(0, match.start() - 6) : match.end() + 2]
                if _CSS_VAR_RE.search(window):
                    continue
                findings.append(
                    Finding(
                        severity="error",
                        category="cli_flag",
                        location=loc,
                        detail=f"Command-line flag exposed in public HTML ({match.group(0)!r}).",
                        rule="cli_flag",
                    )
                )

            for match in _PORT_RE.finditer(line):
                findings.append(
                    Finding(
                        severity="error",
                        category="port_number",
                        location=loc,
                        detail=f"Port number exposed in public HTML ({match.group(0)!r}).",
                        rule="port_number",
                    )
                )

            for match in _ENV_VAR_RE.finditer(line):
                findings.append(
                    Finding(
                        severity="error",
                        category="env_var",
                        location=loc,
                        detail=f"Environment variable name exposed in public HTML ({match.group(0)!r}).",
                        rule="env_var",
                    )
                )

        if norm_track == "track1":
            for rule_id, marker in _TRACK2_MARKERS:
                if marker in line:
                    findings.append(
                        Finding(
                            severity="error",
                            category="track_airgap",
                            location=loc,
                            detail="Track-2 internal marker detected in Track-1 context.",
                            rule=rule_id,
                        )
                    )

        if deny_lower:
            low_line = line.lower()
            for needle in deny_lower:
                if needle in low_line:
                    findings.append(
                        Finding(
                            severity="error",
                            category="private_deny_list",
                            location=loc,
                            detail="Private deny-list entry matched (entry not printed).",
                            rule="deny_list",
                        )
                    )

    return findings


def scan_html_text(
    html: str,
    location: str,
    *,
    track: str = "track1",
    allow_example_emails: bool = False,
    deny_list: Sequence[str] = (),
) -> List[Finding]:
    """Convenience wrapper running strict public-HTML checks on ``html``."""
    return scan_text(
        html,
        location,
        track=track,
        html_public=True,
        allow_example_emails=allow_example_emails,
        deny_list=deny_list,
    )


def _is_binary_bytes(path: Path, raw_bytes: bytes) -> bool:
    if path.suffix.lower() in _BINARY_EXTS:
        return True
    sample = raw_bytes[:8192]
    return b"\x00" in sample


def scan_file(
    path: Path,
    *,
    display_path: Optional[str] = None,
    track: str = "track1",
    html_public: bool = False,
    allow_example_emails: bool = False,
    allow_rfc1918: bool = False,
    deny_list: Sequence[str] = (),
) -> List[Finding]:
    """Scan a single file for forbidden name, binary metadata, and text OPSEC rules."""
    from .metadata import scan_metadata

    loc = display_path if display_path is not None else path.as_posix()
    findings: List[Finding] = []

    reason = is_forbidden_filename(path.name)
    if reason is not None:
        findings.append(
            Finding(
                severity="error",
                category="forbidden_filename",
                location=loc,
                detail=reason,
                rule="forbidden_filename",
            )
        )
        # Never read or echo contents of credential/key files.
        return findings

    if os.path.islink(path):
        target = os.readlink(path)
        if target.startswith(("/", "\\\\", "//")) or re.match(r"^[A-Za-z]:[\\/]", target):
            findings.append(
                Finding(
                    severity="error",
                    category="absolute_symlink",
                    location=loc,
                    detail="Symlink points to a host absolute path.",
                    rule="absolute_symlink",
                )
            )
        return findings

    raw_bytes = path.read_bytes()
    meta_findings = scan_metadata(
        path,
        raw_bytes,
        location=loc,
        deny_list=deny_list,
    )
    findings.extend(meta_findings)

    if _is_binary_bytes(path, raw_bytes):
        if deny_list:
            low_bytes = raw_bytes.lower()
            for entry in deny_list:
                if entry and entry.encode("utf-8").lower() in low_bytes:
                    findings.append(
                        Finding(
                            severity="error",
                            category="private_deny_list",
                            location=loc,
                            detail="Private deny-list entry matched in binary file (entry not printed).",
                            rule="deny_list_binary",
                        )
                    )
        return findings

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        text = raw_bytes.decode("utf-8", errors="replace")

    findings.extend(
        scan_text(
            text,
            loc,
            track=track,
            html_public=html_public,
            allow_example_emails=allow_example_emails,
            allow_rfc1918=allow_rfc1918,
            deny_list=deny_list,
        )
    )
    return findings


def _iter_files(paths: Iterable[Path]) -> List[Tuple[Path, str]]:
    collected: List[Tuple[Path, str]] = []
    for item in paths:
        if item.is_file() or os.path.islink(item):
            collected.append((item, item.as_posix()))
        elif item.is_dir():
            for root, dirs, files in os.walk(item, followlinks=False):
                dirs[:] = sorted(
                    d for d in dirs if d not in {".git", "__pycache__"}
                )
                for fname in sorted(files):
                    fpath = Path(root) / fname
                    rel = fpath.relative_to(item).as_posix()
                    collected.append((fpath, rel))
        else:
            raise FileNotFoundError(f"Path does not exist: {item}")
    return collected


def scan_paths(
    paths: Sequence[Path],
    *,
    track: str = "track1",
    html_public: bool = False,
    allow_example_emails: bool = False,
    allow_rfc1918: bool = False,
    deny_list_path: Optional[Path] = None,
) -> ScanResult:
    """Scan one or more files or directories and return a ``ScanResult``."""
    norm_track = validate_track(track)
    deny = load_deny_list(deny_list_path)
    result = ScanResult(track=norm_track)
    for fpath, display in _iter_files(paths):
        result.scanned_files += 1
        result.findings.extend(
            scan_file(
                fpath,
                display_path=display,
                track=norm_track,
                html_public=html_public,
                allow_example_emails=allow_example_emails,
                allow_rfc1918=allow_rfc1918,
                deny_list=deny,
            )
        )
    return result
