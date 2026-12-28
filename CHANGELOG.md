# Changelog

All notable changes to this action are documented here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.3.1] - 2026-12-29

### Documentation

- Pin all `README.md` workflow examples to the `v1.3.0` commit SHA (`9991193c0c88e2df47fee5d594795c824dd95f1d`).
- Clarify that `ast-slice-mode` and rich job summary workflows involving private findings are intended for private repositories, linking directly to [Redacted job summary & data handling](README.md#redacted-job-summary--data-handling).
- Add an explicit Apache-2.0 `LICENSE` Sections 7–8 ("AS IS" disclaimer of warranty and limitation of liability) reference under [Compliance & Disclaimers](README.md#compliance--disclaimers).

## [1.3.0] - 2026-12-25

### Added

- Opt-in `ast-slice-mode` input (`off`, `shadow`, or `strict`, default `off`) for `mode: scan`, forwarding `--ast-slice` (`shadow`) and `--ast-slice --ast-slice-strict` (`strict`) on stable Vettalon CLI `v0.15.0+` releases after enforcing version `>= 0.15.0` (rejecting all prereleases while allowing build metadata) and `scan --help` flag checks.
- Outputs `ast-slice-mode`, `ast-slice-diagnostics-file` (invocation-private local JSON keyed by `GITHUB_RUN_ID`, `GITHUB_RUN_ATTEMPT`, and a cryptographic `invocation_id`), `filtered-out-by-ast-slice` (uses the explicit numeric CLI summary value when present, defaults to `0` when a valid AST summary omits the field such as `vettalon` v0.15.0 shadow mode, and stays empty when AST slicing did not run or lacked a valid summary), and `upload-outcome`, plus `"ast_slice_mode"` inside `effective-policy-summary`.
- Root `NOTICE` file distinguishing the repository's Apache-2.0 source from independently downloaded runtime scanners (`semgrep==1.181.0` LGPL-2.1 and `gitleaks 8.30.1` MIT).
- Schema-allowlisted redacted `GITHUB_STEP_SUMMARY` table with invocation-identity verification on diagnostics readback, complete per-finding VerifiedGate `N = V + U` reconciliation, distinct `V` evidence-vs-blocking policy labels (with `static_ast_evidence` excluded from `V`), allowlisted AST slice reason codes, symlink-free escaped workspace-relative locations (including workspace-to-project symlink omission), and mandatory legal disclaimers.
- Exit reasons `invalid-input`, `ast-slice-syntax-error`, and `ast-slice-incomplete`.

### Changed

- Enforce dual-layer upload prohibition on exit `2` (empty `upload-file` in Python plus YAML guard requiring `steps.run.outcome == 'success'`, `upload-sarif == 'true'`, non-empty `upload-file`, and effective exit code `0` or `1`).
- Propagate `steps.run.outcome` and `steps.upload.outcome` into `finish` so aborted or failed run/upload steps always resolve to exit `2` without deleting local AST diagnostics.
- Preserve existing `version: latest` default, all four modes, existing outputs, and fail-closed `org-policy` / `org-policy-pubkey` exit `2` behavior.

### Security

- Keep AST diagnostics invocation-private and never upload them to Code Scanning; preserve only safe numeric/enum `vettalon.ast_slice` denominator counts in `upload_projection()`.
- Deterministically redact suspected credentials and tokens (`ghp_`/`gho_`/`ghu_`/`ghs_`/`github_pat_`, `sk-`, `AKIA...`, `AIza...`, `xai-`, `Authorization:` headers, `Bearer` tokens, multiline/truncated PEM private keys, and key-value secret assignments) in uploaded SARIF message fields (`text`, `markdown`, `arguments`) and full multiline CLI failure diagnostic logs.
- Hard-ban raw CLI stderr, source snippets, finding free-text messages, secret literals, symlinks at every path segment, non-allowlisted reason strings, and absolute runner paths from diagnostics JSON and `GITHUB_STEP_SUMMARY`.
- Enforce strict path containment: `sarif-file` must resolve inside `GITHUB_WORKSPACE` or `RUNNER_TEMP` (rejecting `..` and escaping symlinks with `invalid-input`), and `scan` mode `path` must resolve inside `GITHUB_WORKSPACE`.
- Harden `scripts/install-vettalon.sh` against Tar Slip by inspecting every archive member path and type before extracting only the expected `vettalon` binary member.
- Validate `--gate` tokens in preflight (rejecting leading `-` and unknown tokens) and pass `--gate=<value>` to the CLI, validate `install-scanners` strictly as boolean (`true`/`false`), and prevent zero-finding `policy` runs from blocking in `scan` and `toolchain` modes.
- Pin all external GitHub Actions `uses:` references to 40-character commit SHAs (allowing local `./` only for current-checkout self-tests).

### Documentation

- **Local Runner Execution & Visibility** ([Redacted job summary & data handling](README.md#redacted-job-summary--data-handling)): Scans run locally on your GitHub Actions runner; by default no source code, AST data, SARIF report, or job summary is sent to Dudu Technology Ltd. Optional GitHub Code Scanning uploads, `--online` lookups, or `deep` model providers are governed by their respective terms, and GitHub Actions job summaries on public repositories are publicly visible.
- **False-Negative Trade-Off** ([Evidence-Backed Filtering](README.md#evidence-backed-filtering)): Static AST slicing and scanners may miss risks involving dynamic language features (dynamic `require`/`import`, `eval`, reflection, runtime indirection), generated code, or parser and budget limits; reducing alert noise does not guarantee zero false positives or zero false negatives.
- **Non-Certification & Break-Glass Responsibility** ([Blocking Mode & Break-Glass Responsibility](README.md#blocking-mode--break-glass-responsibility)): Passing CI and generated reports are audit-supporting technical evidence only, not proof that code is vulnerability-free or regulatory/compliance certification; blocking enforcement and break-glass override policies remain customer-owned.
- [Compliance & Disclaimers](README.md#compliance--disclaimers), [Public Repository Visibility](README.md#redacted-job-summary--data-handling), [How the CLI is installed](README.md#how-the-cli-is-installed), and [Third-Party Scanners & Licenses](README.md#third-party-scanners--licenses) document all-mode accuracy boundaries, ISO 27001/SOC 2/EU AI Act non-certification, Policy-as-Code ownership, `Unverified != Safe` denominator transparency, public-repo local-SARIF cautions, download integrity boundaries, and runtime scanner licenses.

## [1.2.0] - 2026-12-24

### Added

- Offline dependency checks and strict verification gates using Vettalon CLI v0.12.0 or newer.
- Repository policy input with capability detection and explicit severity overrides. Reserved organization policy inputs fail closed.
- Effective and raw statuses, stable exit reasons, tested commit, policy summary, and verification evidence counters.

### Changed

- All four modes validate private reports before publishing local SARIF. A separate projection is uploaded before reporting a threshold block.
- Invalid, missing, or contradictory reports and failed uploads return Action status `2`. Windows preflight publishes failure outputs before stopping.
- Omitted `fail-on` preserves repository policy or the mode default.

### Security

- Pin external GitHub Actions to full commit SHAs. Scope code-scanning write permission to the trusted upload job.
- Remove private runner metadata and receipt paths from SARIF uploads.

### Documentation

- [Blocking Mode & Break-Glass Responsibility](README.md#blocking-mode--break-glass-responsibility) assigns emergency override design and maintenance to customers who enable blocking. Where applicable law permits, Dudu Technology Ltd. limits liability for indirect or consequential damages from deployment delays or business interruption caused by incorrect blocks or configuration errors.
- [Evidence-Backed Filtering](README.md#evidence-backed-filtering) describes how verification credit depends on the recorded environment and selected policy. Unverified findings still require triage, and compliance certification and third-party attestation require their own assessment.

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
