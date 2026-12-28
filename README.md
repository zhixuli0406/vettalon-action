<p align="center">
  <img src="docs/assets/brand/vettalon-action-readme-banner.png" alt="Vettalon Action: security scanning in GitHub Actions, with SARIF reports and optional AI review" width="880">
</p>

# Vettalon security scan

A GitHub Action that checks your repository for security problems in CI and publishes findings to GitHub code scanning.

It runs the open-source [Vettalon](https://github.com/zhixuli0406/vettalon) CLI. By default Vettalon runs semgrep (with a bundled offline ruleset) and gitleaks, writes a SARIF report, and the action uploads it to code scanning. No configuration, account, or API key is needed for this default mode. An optional `deep` profile adds AI review with models you configure and pay for yourself.

## Contents

- [Quick start](#quick-start)
- [Opt-in static JS/TS AST evidence](#opt-in-static-jsts-ast-evidence)
- [Audit AI agent settings](#audit-ai-agent-settings)
- [Check dependencies](#check-dependencies)
- [Evaluate saved verification evidence](#evaluate-saved-verification-evidence)
- [Inputs](#inputs)
- [Outputs](#outputs)
- [Redacted job summary & data handling](#redacted-job-summary--data-handling)
- [Policy as code](#policy-as-code)
- [Compliance & Disclaimers](#compliance--disclaimers)
- [Blocking Mode & Break-Glass Responsibility](#blocking-mode--break-glass-responsibility)
- [Evidence-Backed Filtering](#evidence-backed-filtering)
- [AI review with your own keys](#ai-review-deep-with-your-own-keys)
- [Third-Party Scanners & Licenses](#third-party-scanners--licenses)

## Quick start

Add `.github/workflows/vettalon.yml`:

```yaml
name: Vettalon

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write   # needed to upload SARIF to code scanning

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: zhixuli0406/vettalon-action@9991193c0c88e2df47fee5d594795c824dd95f1d # v1.3.0
```

This workflow pins both actions to full commit SHAs (the v1.3.0 release of Vettalon Action) and lets you select the CLI release independently with `version`.

Findings appear under **Security → Code scanning**. The job fails when a finding is `high` or above; change that with `fail-on`.

Requirements and limits:

- Python 3.8 or newer on `PATH` (Python 3.11 or newer for repository policy), plus Git and a checked-out repository.
- Linux and macOS runners only (`ubuntu-*`, `macos-*`). The action stops with an error on Windows.
- Code scanning uploads work on public repositories, and on private repositories with GitHub Advanced Security (GitHub Code Security). Otherwise set `upload-sarif: false` and keep the SARIF file as an artifact.
- Pull requests from forks get a read-only token, so the upload step fails there. Set `upload-sarif: 'false'` for fork PRs.
- semgrep follows its default ignore rules: it scans only files tracked by git and skips some folders, including `test/` and `tests/`, unless your repository has its own `.semgrepignore`.
- gitleaks scans git history in a checkout. `actions/checkout` fetches one commit by default; set `fetch-depth: 0` to scan the full history.
- `ast-slice-mode` and rich job summary workflows involving private findings are intended for private repositories; on public repositories, GitHub Actions job summaries and workflow artifacts are publicly visible—see [Redacted job summary & data handling](#redacted-job-summary--data-handling).

## Opt-in static JS/TS AST evidence

Use `ast-slice-mode` in `scan` mode with Vettalon CLI **v0.15.0+** to attach bounded static JS/TS AST evidence (`static_ast_evidence`) to existing findings. It is `off` by default so existing workflows keep `version: latest` and unchanged CLI invocations.

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    persist-credentials: false
- uses: zhixuli0406/vettalon-action@9991193c0c88e2df47fee5d594795c824dd95f1d # v1.3.0
  with:
    mode: scan
    version: v0.15.0
    ast-slice-mode: shadow
    fail-on: high
```

Modes for `ast-slice-mode` (case-insensitive, `scan` mode only):

- `off` (default): passes no AST flags and preserves existing v1.2.0 behavior across all four modes.
- `shadow`: passes `--ast-slice` to attach static AST evidence in shadow mode without changing findings, severity, or VerifiedGate denominator (`N = V + U`).
- `strict`: passes `--ast-slice --ast-slice-strict` and fails closed with Action exit code `2` (`ast-slice-syntax-error` or `ast-slice-incomplete`) whenever any AST slice unit is incomplete.

Setting `ast-slice-mode` to `shadow` or `strict` with any non-`scan` mode (`toolchain`, `deps-check`, `verification-gate`) or an unknown value fails preflight with exit code `2` (`invalid-input`). Enabling AST slicing against a CLI older than `0.15.0`, any prerelease version (such as `0.15.0-rc.1` or `0.15.1-rc.1`), or a CLI whose `scan --help` lacks the required flags fails with exit code `2` (`cli-unsupported`) rather than downgrading to `off`. Stable releases with build metadata (such as `0.15.0+build.1`) remain accepted.

When `strict` exits `2`, Code Scanning upload is blocked at both layers (`upload-file` stays empty in Python and the upload step enforces `steps.run.outcome == 'success'`, `upload-sarif == 'true'`, non-empty `upload-file`, and effective exit code `0` or `1`). Local diagnostics remain on the runner in the invocation-private JSON path returned by `ast-slice-diagnostics-file` and are never uploaded to Code Scanning.

**VerifiedGate denominator invariance:** on the same complete scan baseline, `off` and `shadow` report identical `N = V + U` (`verification-total-active`, `verification-verified-backed`, `verification-unverified-denominator`). `static_ast_evidence` is tracked separately and never increments `V` or alters `N = V + U`. `filtered-out-by-ast-slice` uses the explicit numeric CLI summary value when present, defaults to `0` when a valid AST summary omits the field (such as `vettalon` v0.15.0 shadow mode), and stays empty when AST slicing did not run or lacked a valid summary. When `strict` fails with exit `2` and lacks a complete scan baseline, `N/V/U` is reported as unavailable (empty outputs, never `0` or stale prior values). See [Compliance & Disclaimers](#compliance--disclaimers) for AST-slice trade-offs and `Unverified != Safe` boundaries.

## Audit AI agent settings

Use Vettalon CLI **v0.10.0+** to check AI agent settings, hooks, tasks, and instructions with the toolchain rules. Add these steps to a Linux or macOS job with the same code scanning permissions as above.

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    persist-credentials: false
- uses: zhixuli0406/vettalon-action@9991193c0c88e2df47fee5d594795c824dd95f1d # v1.3.0
  with:
    mode: toolchain
    fail-on: high
```

Toolchain mode skips semgrep and gitleaks. The default `project` scope audits the checkout or a subdirectory selected by `path`. The path must resolve inside the workspace. Set `upload-sarif: 'false'` for `user` or `all` scope and read the local `sarif-file` because the report can contain runner home settings. The audit reports incomplete coverage with exit code `2` by default. Set `allow-incomplete: 'true'` and `upload-sarif: 'false'` to use the severity threshold for an incomplete local audit. If upload is enabled and coverage is incomplete, the Action returns `2` with `result-conflict`, preserves the CLI exit in `raw-exit-code`, and keeps a consistent report for local diagnostics only. See the [toolchain rule catalog](https://vettalon.dudustudio.monster/rules/).

## Check dependencies

Use these inputs on the Vettalon Action step to check dependency declarations and imports with CLI v0.12.0 or newer.

```yaml
with:
  mode: deps-check
  version: v0.12.0
  path: services/api
  fail-on: high
```

The dependency check runs offline and skips semgrep and gitleaks installation. Set `fail-on` to `none`, `low`, `medium`, `high`, or `critical`. The default is `high`. Incomplete coverage always returns Action exit code `2`. If the CLI reports a missing malicious-package index, provision it in the runner's Vettalon state directory before the offline check. The default upload category is `vettalon-deps-check`.

## Evaluate saved verification evidence

Use these inputs with CLI v0.12.0 or newer and a saved Vettalon audit JSON report. Receipt files and directories can be listed one per line.

```yaml
with:
  mode: verification-gate
  version: v0.12.0
  verification-report: evidence/audit.json
  verification-receipts: |
    evidence/receipts
    evidence/other-receipts
  verification-public-key: evidence/signer.pem
  verification-min-severity: high
  verification-min-evidence: differential
```

The gate runs offline and skips scanner installation. A public key makes valid signatures mandatory for receipt credit. Use a trusted key from your own workflow or trusted storage. The gate treats incomplete evidence as an error. If the audit records `repo_commit`, it must match the checkout's `tested-sha`. The default upload category is `vettalon-verification-gate`.

## Inputs

| Input | Default | Description |
|---|---|---|
| `mode` | `scan` | `scan` checks source code and secrets. `toolchain` audits AI agent settings. `deps-check` checks dependencies locally. `verification-gate` evaluates saved audit evidence. |
| `ast-slice-mode` | `off` | Opt-in static JS/TS AST evidence mode (`off`, `shadow`, or `strict`, case-insensitive). Supported on `mode: scan` only; `shadow` and `strict` require Vettalon CLI `v0.15.0+`. |
| `toolchain-scope` | `project` | `project`, `user`, or `all`. The latter two require `upload-sarif: 'false'`. |
| `toolchain-agent` | `all` | `all`, `claude`, `codex`, `cursor`, `windsurf`, `vscode`, `gemini`, or `shared`. |
| `allow-incomplete` | `false` | Set to `true` with `upload-sarif: 'false'` to let an incomplete toolchain audit use the `fail-on` exit status. |
| `version` | `latest` | CLI version, either `latest` or a release tag such as `v0.10.0`. |
| `path` | `.` | Directory to scan, relative to and contained within `GITHUB_WORKSPACE`. SARIF paths are rewritten so alerts point at the right files. |
| `profile` | `quick` | `quick`: open-source scanners only with no network calls during the scan itself (skip scanner downloads with `install-scanners: 'false'`; the composite Action's CLI install step still fetches the configured `vettalon` CLI version or `VETTALON_DOWNLOAD_BASE` mirror, and SARIF upload requires network unless `upload-sarif: 'false'`), no AI. `deep`: adds AI review; needs `config` and your own API keys (see below). |
| `fail-on` | Mode default | Use `none`, `low`, `medium`, `high`, or `critical`. Scan and toolchain also accept `info`. Omitting this input preserves repository policy, or defaults to `high`. An explicitly empty value leaves the flag unset. In scan mode with `gates`, the CLI default is then `none`. |
| `policy` | | Workspace path to a versioned `vettalon.policy.toml`. Requires CLI support for the selected mode. |
| `org-policy` | | Reserved organization policy file. The Action rejects this input while organization signature enforcement is unavailable. |
| `org-policy-pubkey` | | Reserved PEM verification key for the organization policy. |
| `verification-report` | | Required saved audit JSON for `verification-gate`. |
| `verification-receipts` | | Receipt file or directory paths, one path per line. |
| `verification-public-key` | | PEM public key path. Supplying it requires signed receipts. |
| `verification-min-severity` | `high` | `low`, `medium`, `high`, or `critical`. |
| `verification-min-evidence` | `differential` | `differential`, `target`, or `confirmed`. |
| `verification-allow-maintainer-confirmed` | `false` | Set to `true` to accept maintainer-confirmed findings. Required for `confirmed` minimum evidence. |
| `gates` | | Policy gate conditions, one per line. Each line becomes a `--gate` flag. Blank lines and lines starting with `#` are ignored. |
| `config` | | Path to a Vettalon model config (TOML) for `deep`. It must be outside the scanned directory; Vettalon refuses a config that lives inside the repository it scans. |
| `sarif-file` | `vettalon.sarif` | Where to write the SARIF report. Must resolve inside `GITHUB_WORKSPACE` or `RUNNER_TEMP` with no `..` traversal or escaping symlinks. |
| `upload-sarif` | `true` | Upload the SARIF report to code scanning. Accepts `true` or `false` (case-insensitive). Toolchain `user` or `all` scope requires `false`. |
| `category` | | Code scanning category for the upload. Defaults to `vettalon-toolchain`, `vettalon-deps-check`, or `vettalon-verification-gate` in the corresponding mode. Use distinct values to keep reports from multiple paths. |
| `install-scanners` | `true` | Accepts `true` or `false` (case-insensitive; validated in preflight). Installs semgrep (pipx, or `pip --user`) and gitleaks (official release, checksum verified) when they are not already on `PATH`. If an install fails, the scan still runs and the report lists the scanner as missing. Only scan mode runs this step. |
| `install-method` | `release` | `release`: download the prebuilt CLI and verify its SHA-256 checksum; if no release asset exists, build from source instead. `source`: always build with `cargo install --locked --git https://github.com/zhixuli0406/vettalon`. |

Use `toolchain-scope`, `toolchain-agent`, and `allow-incomplete` with toolchain. Use `profile`, `gates`, and `config` with scan. Use `verification-min-severity` for the verification gate threshold.

## Outputs

| Output | Description |
|---|---|
| `sarif-file` | Path of the validated local SARIF report. Empty when no usable report was published. |
| `exit-code` | Effective Action status. `0` passed, `1` blocked by a threshold or policy, and `2` indicates an execution, input, evidence, configuration, or upload failure. |
| `raw-exit-code` | CLI mode command exit code, empty when the command did not run. |
| `exit-reason` | Stable reason for the effective status. |
| `tested-sha` | Commit from `git rev-parse HEAD` in the checked-out repository. |
| `effective-policy-summary` | Single-line JSON with `mode`, `cli_version`, `threshold`, `policy_source` (`default`, `input`, `repository`, or `input+repository`), `policy_digest` (SHA-256 hex or `null`), and `ast_slice_mode` (`off`, `shadow`, or `strict`). Empty if execution stops before identifying the CLI. |
| `ast-slice-mode` | Effective AST slice mode (`off`, `shadow`, or `strict`). |
| `ast-slice-diagnostics-file` | Absolute path to an invocation-private local AST diagnostics JSON file (counts, allowlisted reason codes, and validated symlink-free workspace-relative locations only; zero raw stderr, snippets, or secrets). Populated when AST slicing runs, empty otherwise. Never uploaded to code scanning. |
| `filtered-out-by-ast-slice` | Uses the explicit numeric CLI summary value when present, defaults to `0` when a valid AST summary omits the field (such as `vettalon` v0.15.0 shadow mode), and stays empty when AST slicing did not run or lacked a valid summary. Read alongside `verification-unverified-denominator`. |
| `upload-outcome` | Outcome of the SARIF upload step (`success`, `skipped`, `failure`, or `cancelled`). |
| `verification-total-active` | All active findings in the evaluated report. |
| `verification-verified-backed` | Active findings backed by the selected evidence policy. |
| `verification-unverified-denominator` | Active findings without qualifying verification evidence. |
| `verification-maintainer-confirmed` | Active findings with maintainer confirmation. This count can overlap with the verified-backed and unverified counts. |
| `verification-rejected-receipts` | Number of rejected receipts. |

Exit reasons are `passed`, `threshold-blocked`, `unsupported-os`, `install-failed`, `invalid-input`, `policy-invalid`, `org-policy-invalid`, `org-policy-unavailable`, `cli-unsupported`, `report-missing`, `report-invalid`, `result-conflict`, `ast-slice-syntax-error`, `ast-slice-incomplete`, and `upload-failed`. A strict AST incomplete result uses `ast-slice-syntax-error` (when structured parse/syntax errors are reported) or `ast-slice-incomplete` (for other structured AST gaps), while keeping local diagnostics and blocking Code Scanning upload. Other strict incomplete results use `result-conflict` with the original CLI status.

The upload uses a SARIF projection that preserves rules, locations, VerifiedGate evidence counts, and safe numeric/enum AST-slice summary counts (never raw paths, host paths, or code snippets) while removing runner invocation details, private properties, and receipt rejection paths, and deterministically redacting suspected secrets/tokens from uploaded message fields. The local report retains detailed metadata. The Action uploads complete passing and blocking reports before returning their result. Incomplete reports remain available for local diagnostics when the report and exit status agree. If a requested upload or the run step fails or is aborted, the effective status becomes `2` (`upload-failed` or `report-invalid`). To inspect outputs after failure, use `continue-on-error: true` and check `steps.<id>.outcome`.

## Redacted job summary & data handling

When `GITHUB_STEP_SUMMARY` is set, the `finish` step verifies invocation identity (`run_id`, `run_attempt`, `invocation_id`, `tested_sha`, `mode`, `ast_slice_mode`) before reading local diagnostics and appends a compact Markdown table built strictly from schema-allowlisted fields: `mode`, `ast_slice_mode`, `tested_sha`, `run_attempt`, `effective_exit_code`, `exit_reason`, VerifiedGate aggregates (`N`, `V`, `U` with an explicit evidence-vs-blocking policy label derived from the active configuration and `static_ast_evidence` excluded from `V`), AST slice unit counts (`total_units`, `evaluated`, `skipped`, `incomplete`, `filtered_out_by_ast_slice`) with allowlisted reason codes (collapsing unknown reason strings to `unknown_reason`), and up to 10 escaped, symlink-free workspace-relative locations (omitted completely if any path segment from workspace root through project root is a symlink) with positive line numbers. Raw CLI stderr, source code snippets, finding free-text messages, secret literals, symlinks at any path segment, and absolute runner paths are never written to the job summary or diagnostics JSON.

**Local runner execution & visibility:** Scans execute locally on your GitHub Actions runner. By default, no source code, AST data, SARIF report, or job summary is sent to Dudu Technology Ltd. Optional GitHub Code Scanning uploads, `--online` lookups, or `deep` model providers are governed by their respective terms.

> **Public Repository Visibility:** On **public repositories**, GitHub Actions job summaries and workflow artifacts are publicly visible. Because the local `sarif-file` retains full unprojected metadata (including `environmentVariables`, `receipt_path`, and source `snippet` fields), **never publish the unprojected local SARIF file as a public workflow artifact** on public repositories. Rely on the projected Code Scanning upload (which strips private metadata and redacts suspected secrets) or keep local SARIF restricted to private runners/artifacts.

## How the CLI is installed

With `install-method: release` the action downloads `vettalon-<os>-<arch>.tar.gz` and its `.sha256` file from the CLI's GitHub release. A missing or wrong checksum stops the job; the action never installs an unverified binary. Before extraction, `scripts/install-vettalon.sh` inspects all archive member paths and types (blocking Tar Slip, symlinks, hardlinks, and unexpected files) and extracts only the `vettalon` binary. If the server answers 404 for the tarball (the requested version has no release asset), the action builds the CLI from source with `cargo install`, which takes a few minutes; with `version: latest` that build uses the CLI's default branch, not a tagged release. Any other download error stops the job instead of falling back. GitHub-hosted runners include a Rust toolchain; on self-hosted runners install Rust 1.88 or newer first (for example with `dtolnay/rust-toolchain`). Pin `version` to a tag for reproducible builds.

**Download integrity & supply-chain transparency:**
- `vettalon` and `gitleaks` release downloads verify same-origin release SHA-256 checksums; the Action installer does **not** perform Sigstore/Cosign or GitHub Attestation signature verification.
- `semgrep` is installed via `pipx`/`pip` pinned by version (`semgrep==1.181.0`) without `pip --require-hashes` pinning.
- The composite Action's `Install vettalon` step always runs `scripts/install-vettalon.sh` to fetch (or build) the configured `vettalon` CLI version even if a `vettalon` binary is already on `PATH`. Optional scanner downloads can be skipped with `install-scanners: 'false'` when `semgrep` and `gitleaks` are pre-installed, and SARIF upload requires network unless `upload-sarif: 'false'`.
- For high-assurance, regulated, or strictly air-gapped runners with zero outbound network access, either run a pre-installed, independently verified `vettalon` binary directly in a custom workflow step (outside this composite Action), or serve verified release artifacts from an internal mirror via `VETTALON_DOWNLOAD_BASE` with `install-scanners: 'false'`, `upload-sarif: 'false'`, a pinned CLI `version` tag, and a full 40-character Action commit SHA.
- Environment overrides `VETTALON_REPO` and `VETTALON_DOWNLOAD_BASE` in `scripts/install-vettalon.sh` are intended for controlled testing or internal mirrors only; do not populate them from untrusted workflow inputs.

## Policy as code

Set `policy` to a `vettalon.policy.toml` file inside the checkout. The action rejects missing files, paths that resolve outside the checkout, and invalid versioned TOML. It checks the installed CLI's help before forwarding `--policy`. CLI v0.12.0 does not expose this flag for these modes, so enabling the input with that release returns `cli-unsupported`. See [Compliance & Disclaimers](#compliance--disclaimers) for repository-maintainer ownership of custom policy rules, allowlists, and suppressions.

```toml
schema_version = 1

[scan]
fail_on = "critical"
```

```yaml
with:
  policy: .github/vettalon.policy.toml
```

Mode-specific thresholds override `[defaults]`. Use `fail_on` for scan, toolchain, and dependency checks, and `min_severity` for verification. Omit the threshold input to let the CLI apply repository policy. An explicit level overrides the policy threshold. If the file has no applicable threshold, the Action reports `threshold: "policy"` and uses the CLI's severity decision after validating the report. Organization policies require the organization's policy file, a valid PEM public key, and organization signature enforcement. The reserved organization inputs fail closed in this release.

### Scan policy gates

`fail-on` only looks at severity. Gates add conditions; the job fails if any gate fails. Tokens:

| Token | Meaning | Default |
|---|---|---|
| `severity>=LEVEL` | Count findings at or above this level | `info` |
| `status=a,b` | Count only these statuses: `candidate`, `confirmed`, `needs_human` | `candidate,confirmed` |
| `cross_family` | Count only findings upheld by a reviewer model from a different vendor, or confirmed by a person (`deep` only) | off |
| `count>N` / `count>=N` | Fail when the count reaches this (required) | |

Fail only on critical findings, and on more than five medium ones:

```yaml
      - uses: zhixuli0406/vettalon-action@9991193c0c88e2df47fee5d594795c824dd95f1d # v1.3.0
        with:
          fail-on: none
          gates: |
            severity>=critical count>0
            severity>=medium count>5
```

With `deep`, fail only when a high finding was upheld by a second model family or confirmed by a person:

```yaml
          gates: |
            severity>=high status=confirmed,needs_human cross_family count>0
```

## Compliance & Disclaimers

1. **All-Mode Accuracy Boundary:** Across all modes (`scan`, `toolchain`, `deps-check`, and `verification-gate`) and profiles (`quick`, `deep`, and `ast-slice-mode`), static scanners, dependency rules, AST analyzers, and optional AI reviewers provide best-effort detection only. There is no guarantee of zero false positives or zero false negatives.
2. **Non-Certification & No Legal Advice:** Passing CI, SARIF reports, job summaries, and verification outputs constitute audit-supporting technical evidence only. They do **not** prove software is vulnerability-free, do **not** constitute legal advice, and do **not** confer ISO 27001, SOC 2, EU AI Act, or other regulatory or compliance certification or third-party attestation.
3. **Policy-as-Code Responsibility:** Repository maintainers and operators are solely responsible for authoring, reviewing, and maintaining custom `vettalon.policy.toml` rules, `--gate` expressions, allowlists, suppressions, `.semgrepignore` rules, and break-glass overrides.
4. **AST-Slice Trade-Off & `Unverified != Safe` Denominator Transparency:** Dynamic language features (dynamic `require`/`import`, `eval`, reflection, runtime indirection), generated code, and parser/resource limits can cause incomplete slices or missed risks. `strict` mode fails closed on incomplete slices rather than silently passing. Findings in `verification-unverified-denominator` (`U`) are **not** safe and still require triage; inspect `filtered-out-by-ast-slice` alongside `verification-unverified-denominator` to maintain full denominator visibility.

This action is provided on an "AS IS" basis without warranties or conditions of any kind, subject to the Disclaimer of Warranty and Limitation of Liability in Apache-2.0 [LICENSE](LICENSE) Sections 7–8.

## Blocking Mode & Break-Glass Responsibility

Customers who enable blocking are responsible for designing and maintaining an emergency override procedure. Define who can authorize an override, how to record the decision, and when to restore normal enforcement. To the extent permitted by applicable law, Dudu Technology Ltd. is not liable for indirect or consequential damages arising from deployment delays or business interruption caused by a rule incorrectly blocking a deployment or by configuration errors.

## Evidence-Backed Filtering

Verification credit reflects the evidence available from the recorded environment and the selected policy. `static_ast_evidence` is static analysis context only and does not confer verification receipt credit or alter the VerifiedGate denominator (`N = V + U`). Items in the unverified denominator still require triage.

**False-negative trade-off:** Dynamic language features (dynamic `require`/`import`, `eval`, reflection, runtime indirection), generated code, and parser or resource limits can cause missed risks. Reducing alert noise does not guarantee zero false positives or zero false negatives.

**Non-certification:** Passing CI and generated reports are audit-supporting technical evidence only, not proof that software is vulnerability-free, regulatory compliance certification, or third-party attestation. Compliance certification and third-party attestation require their own independent assessment.

## AI review (`deep`) with your own keys

`profile: deep` adds AI review on top of the scanners: one model looks for vulnerabilities in the highest-risk modules and a model from a different vendor tries to refute each finding. You bring the models and the keys. The action ships no keys, and in the default `quick` mode your code is not sent anywhere.

**Data egress:** in `deep` mode, source code from the audited modules is sent to the model providers in your config. Only use providers your organization allows to receive this code.

Write the config to `runner.temp` (outside the scanned repository) and pass keys as secrets through `env`:

```yaml
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Write Vettalon model config
        run: |
          cat > "$RUNNER_TEMP/vettalon.toml" <<'EOF'
          [[model]]
          id = "deepseek"
          backend = "openai"
          family = "deepseek"
          base_url = "https://api.deepseek.com/v1"
          model = "deepseek-chat"
          api_key_env = "DEEPSEEK_API_KEY"
          roles = ["finder"]

          [[model]]
          id = "qwen"
          backend = "openai"
          family = "qwen"
          base_url = "https://openrouter.ai/api/v1"
          model = "qwen/qwen3-coder"
          api_key_env = "OPENROUTER_API_KEY"
          roles = ["verifier"]
          EOF
      - uses: zhixuli0406/vettalon-action@9991193c0c88e2df47fee5d594795c824dd95f1d # v1.3.0
        env:
          DEEPSEEK_API_KEY: ${{ secrets.DEEPSEEK_API_KEY }}
          OPENROUTER_API_KEY: ${{ secrets.OPENROUTER_API_KEY }}
        with:
          profile: deep
          config: ${{ runner.temp }}/vettalon.toml
```

The config never contains a key, only the name of the environment variable that holds it. Any OpenAI-compatible API works; see the CLI's [`vettalon.example.toml`](https://github.com/zhixuli0406/vettalon/blob/main/vettalon.example.toml) for all options. Notes:

- Secrets are not available to workflows triggered by pull requests from forks. Without a key the AI review is skipped, the report marks the run as incomplete, and only the scanner findings count. Do not work around this with `pull_request_target` plus a checkout of the PR branch: that hands your keys to untrusted code.
- By default the CLI reviews the 5 highest-ranked modules per run, which bounds the API cost.
- AI findings that no person has confirmed have status `needs_human`. They do not count toward `fail-on` unless you add a gate that includes them.

## Open-source core and Vettalon Pro

This action and the Vettalon CLI are free and open source (Apache-2.0). Vettalon Pro, a separate paid product with a desktop app, a local dashboard and report generation, is not needed for this action and is not used by it. See [vettalon.dudustudio.monster](https://vettalon.dudustudio.monster/#editions).

## Third-Party Scanners & Licenses

This repository contains only the Apache-2.0 composite Action source code and does **not** bundle or redistribute third-party scanners. When `mode: scan` runs with `install-scanners: true`, your runner independently downloads optional upstream tools subject to their own licenses: Semgrep (`semgrep==1.181.0`, LGPL-2.1) and Gitleaks (`8.30.1`, MIT). See [NOTICE](NOTICE) for full attribution and runtime download disclosures.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
