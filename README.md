# labgate

Unified, zero-dependency Python 3.9+ OPSEC, binary metadata, Track-1/Track-2
air-gap, and Git authorship gatekeeper CLI and `pre-push` hook for Nirry Labs
repositories.

Built purely on the Python standard library — no runtime dependencies, no
network calls.

## Installation

Install from PyPI (imports as `labgate` and provides the `labgate` CLI):

```sh
pip install nirrylabs-labgate
```

Or install from a local checkout or release wheel:

```sh
pip install .
```

Or run directly without installing:

```sh
python -m labgate --help
```

## Usage

### Check specific files

```sh
labgate check-files docs/report.md dist/paper.pdf assets/figure.png
```

Enable strict public-site HTML checks (internal routes, source filenames,
command-line flags while skipping CSS custom properties, port numbers, and
uppercase environment variables):

```sh
labgate check-files --html-public journey/index.html
```

Allow standard synthetic `example.com` addresses in test fixtures only when
explicitly requested:

```sh
labgate check-files --allow-example-emails tests/fixtures.json
```

### Check a repository

Scans tracked files (never `.git/` binaries), checks embedded PDF/PNG/JPEG
metadata, validates Track-1/Track-2 air-gap boundaries, and verifies
`GIT_AUTHOR_IDENT`, `GIT_COMMITTER_IDENT`, and commit log identities match
`Nirry <labs@nirry.net>`:

```sh
labgate check-repo . --track track1
labgate check-repo . --track track1 --json
labgate check-repo . --track track2
```

### Install the Git `pre-push` hook

```sh
labgate install-hook . --track track1
```

Pass `--html-public` to run strict public-site HTML checks on push as well.

### External private deny-list

Provide an out-of-repo deny-list (one entry per line, `#` comments allowed) via
the `NIRRY_SITE_DENY` environment variable, `--deny-list <path>`, or the default
config location under the user's `.config/nirry-site/deny.txt`. Matched entries
are never printed in output.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Clean (no errors; warnings do not fail the gate) |
| `1` | One or more error findings detected |
| `2` | Usage error (bad flags, missing path, non-repository hook target) |

## What it checks

- **Home-folder paths**: Unix and Windows user-directory prefixes and tilde-slash
  shortcuts.
- **IPv4 addresses and local hostnames**: dotted-quad IPv4 addresses and mDNS
  `.local` hosts (excluding common Python `threading.local` code references).
- **Email addresses**: non-`nirry.net` addresses (allowing `labs@nirry.net`,
  `requests@nirry.net`, and synthetic test domains only with
  `--allow-example-emails`).
- **Secret and credential patterns**: API key prefixes, cloud access keys, chat
  tokens, and PEM private key headers.
- **Forbidden filenames**: key/token files, client credential JSON, environment
  files, and OS metadata junk files.
- **Strict HTML public checks (`--html-public`)**: strips `<style>` and non-JSON
  `<script>` blocks while preserving line numbers, then checks internal routes,
  source filenames, CLI flags (ignoring CSS custom properties), ports, and
  uppercase environment variable names.
- **Track air-gap (`--track track1` vs `track2`)**: blocks internal Track-2
  markers in `track1` repositories.
- **Binary metadata**: pure-Python parsers for PDF Info/XMP dictionaries, PNG
  text/compressed-text/EXIF chunks, and JPEG APP1 EXIF/COM/APP13 segments.
- **Git authorship**: verifies repo config and commit history match
  `Nirry <labs@nirry.net>`.
- **Terminology hygiene (warning)**: flags unguarded heuristic uses of
  thermodynamic free-energy labels for manual review.

## License

MIT — Copyright (c) 2026 Nirry.
