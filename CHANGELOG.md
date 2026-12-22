# Changelog

All notable changes to this action are documented here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.1.0] - 2026-12-22

### Added

- `mode: toolchain` audits AI agent settings with Vettalon CLI v0.10.0+ and its `tc-rules-4` rules, with inputs for scope, agent, and incomplete audit handling.
- Toolchain reports use repository-relative SARIF URIs and the default `vettalon-toolchain` code scanning category. Valid reports upload before the audit exit status is propagated.
- Unit tests for mode validation, exit codes, and SARIF handling, plus toolchain self-tests on Linux and macOS.

### Changed

- README opens with the new Vettalon Action banner (Dudu C1 identity: the V
  mark in navy and teal `#0C7580`), stored at
  `docs/assets/brand/vettalon-action-readme-banner.png`. The Marketplace
  badge stays `shield` / `blue`: GitHub's fixed color set has no teal, and
  blue is the closest allowed hue.

### Security

- Reject conflicting mode inputs before installation and require local SARIF output for audits that include runner home settings.

## [1.0.0] - 2026-10-15

### Added

- Composite action `Vettalon security scan`: installs the Vettalon CLI, runs
  `vettalon scan`, uploads SARIF to GitHub code scanning with
  `github/codeql-action/upload-sarif@v4`, then fails the job if the scan's
  exit code is not 0.
- Inputs `version`, `path`, `profile`, `fail-on`, `gates`, `config`,
  `sarif-file`, `upload-sarif`, `category`, `install-scanners`,
  `install-method`;
  outputs `sarif-file` and `exit-code`.
- CLI install from GitHub release assets with SHA-256 verification (fails
  closed on a missing or wrong checksum), falling back to
  `cargo install --locked --git` only when the release asset returns 404.
- Optional install of semgrep 1.181.0 (pipx or `pip --user`) and gitleaks
  8.30.1 (official release, checked against its checksums file).
- SARIF paths are prefixed with `path` when a sub-directory is scanned, so
  alerts point at the right files.
- Self-test workflow on ubuntu-latest and macos-latest against a deliberately
  vulnerable fixture, plus a check that Windows runners are refused.
