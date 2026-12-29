# Changelog

All notable changes to labgate are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] — 2026-12-29

### Fixed
- `labgate.hooks.render_pre_push_hook`: retry with empty `PYTHONPATH` and set
  clean sibling/repo fallback `PYTHONPATH` without appending a polluted caller
  value (fixes Windows/MSYS `pre-push` failures when a Windows backslash
  `PYTHONPATH` is set in the caller shell).

### Added
- `--allow-rfc1918` / `allow_rfc1918=False` option on `check-files`,
  `check-repo`, `scan_paths`, `scan_file`, and `scan_text` to permit RFC 1918
  private and RFC 5737 TEST-NET IPv4 documentation addresses in network-tool
  repositories (remains strict/blocked in default and `--html-public` modes).

## [0.1.0] — 2026-12-29

First release.

### Added
- `labgate.scanner` — text/HTML/Markdown/JSON/code OPSEC scanner covering
  internal routes and source filenames (strict public HTML mode), CLI flags
  (excluding CSS custom properties), IPv4 addresses, home-folder paths,
  non-`nirry.net` emails (with optional allow flag for standard test domains),
  secret/API token patterns, forbidden key filenames, external private
  deny-lists (never echoing matched entries), and Track-1/Track-2 air-gap
  enforcement.
- `labgate.metadata` — pure-Python detectors for PDF Info/XMP metadata, PNG
  text/EXIF chunks (including compressed text chunks), and JPEG EXIF/COM/APP13
  metadata segments leaking personal paths or non-lab identities.
- `labgate.git_checks` — verifies `GIT_AUTHOR_IDENT`, `GIT_COMMITTER_IDENT`,
  and commit history match `Nirry <labs@nirry.net>`, and scans tracked files
  without touching `.git/` binaries.
- `labgate.hooks` — installs an executable POSIX `pre-push` hook invoking
  `labgate check-repo`.
- `labgate.cli` — subcommands `check-files`, `check-repo`, and `install-hook`
  with `--track`, `--html-public`, `--allow-example-emails`, `--deny-list`,
  and `--json`. Also supports `python -m labgate`.
- Zero runtime dependencies (Python 3.9+ standard library only).
