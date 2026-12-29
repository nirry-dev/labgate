"""labgate: zero-dependency OPSEC, metadata, track air-gap, and Git gatekeeper."""

__version__ = "0.1.1"

from .git_checks import (
    EXPECTED_EMAIL,
    EXPECTED_IDENT,
    EXPECTED_NAME,
    check_git_identity,
    check_git_log,
    check_repo,
    get_tracked_files,
    is_git_repo,
)
from .hooks import install_pre_push_hook, render_pre_push_hook
from .metadata import (
    scan_jpeg_metadata,
    scan_metadata,
    scan_pdf_metadata,
    scan_png_metadata,
)
from .scanner import (
    Finding,
    ScanResult,
    extract_html_text,
    is_forbidden_filename,
    load_deny_list,
    scan_file,
    scan_html_text,
    scan_paths,
    scan_text,
)

__all__ = [
    "EXPECTED_EMAIL",
    "EXPECTED_IDENT",
    "EXPECTED_NAME",
    "Finding",
    "ScanResult",
    "__version__",
    "check_git_identity",
    "check_git_log",
    "check_repo",
    "extract_html_text",
    "get_tracked_files",
    "install_pre_push_hook",
    "is_forbidden_filename",
    "is_git_repo",
    "load_deny_list",
    "render_pre_push_hook",
    "scan_file",
    "scan_html_text",
    "scan_jpeg_metadata",
    "scan_metadata",
    "scan_paths",
    "scan_pdf_metadata",
    "scan_png_metadata",
    "scan_text",
]
