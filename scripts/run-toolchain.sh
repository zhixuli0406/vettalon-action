#!/usr/bin/env bash
# Validate action mode inputs before installing tools, or run a toolchain audit.
set -euo pipefail

fail_input() {
  printf '::error::%s\n' "$1" >&2
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    report_result 2 ""
  fi
  exit 2
}

resolve_path() {
  # A sentinel preserves any trailing newlines in the canonical path.
  python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve(strict=True), end=".")' "$1"
}

validate_inputs() {
  scope="${INPUT_TOOLCHAIN_SCOPE-project}"
  agent="${INPUT_TOOLCHAIN_AGENT-all}"
  allow_incomplete="${INPUT_ALLOW_INCOMPLETE-false}"
  upload_sarif="${INPUT_UPLOAD_SARIF-true}"
  case "${INPUT_MODE-scan}" in
    scan)
      if [[ "$scope" != project || "$agent" != all || "$allow_incomplete" != false ]]; then
        fail_input "Use mode: toolchain to set toolchain-scope, toolchain-agent, or allow-incomplete."
      fi
      return
      ;;
    toolchain) ;;
    *) fail_input "mode must be 'scan' or 'toolchain'." ;;
  esac

  case "$scope" in
    project | user | all) ;;
    *) fail_input "toolchain-scope must be 'project', 'user', or 'all'." ;;
  esac
  case "$agent" in
    all | claude | codex | cursor | windsurf | vscode | gemini | shared) ;;
    *) fail_input "toolchain-agent must be 'all', 'claude', 'codex', 'cursor', 'windsurf', 'vscode', 'gemini', or 'shared'." ;;
  esac
  case "$allow_incomplete" in
    true | false) ;;
    *) fail_input "allow-incomplete must be 'true' or 'false'." ;;
  esac

  local profile="${INPUT_PROFILE-quick}"
  if [[ ( -n "$profile" && "$profile" != quick ) || -n "${INPUT_GATES-}" || -n "${INPUT_CONFIG-}" ]]; then
    fail_input "Toolchain mode does not accept a non-default profile, gates, or config."
  fi
  # Match GitHub Actions' case-insensitive upload condition.
  case "$upload_sarif" in
    [tT][rR][uU][eE]) upload_sarif=true ;;
    [fF][aA][lL][sS][eE]) upload_sarif=false ;;
    *) fail_input "upload-sarif must be 'true' or 'false' in toolchain mode." ;;
  esac
  if [[ "$scope" != project && "$upload_sarif" != false ]]; then
    fail_input "User and all scopes can include runner home settings. Set upload-sarif: 'false' and read the local sarif-file."
  fi

  sarif_file="${INPUT_SARIF_FILE-vettalon.sarif}"
  if [[ -z "$sarif_file" || "$sarif_file" == *$'\n'* || "$sarif_file" == *$'\r'* ]]; then
    fail_input "sarif-file must be a non-empty single-line path."
  fi

  if ! command -v python3 >/dev/null 2>&1 ||
     ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null; then
    fail_input "Toolchain mode requires Python 3.8 or newer (python3 on PATH)."
  fi

  local input_path="${INPUT_PATH-.}"
  [[ -n "${GITHUB_WORKSPACE:-}" && -n "$input_path" ]] || fail_input "path must name a directory in GITHUB_WORKSPACE."
  [[ "$input_path" == /* ]] || input_path="$GITHUB_WORKSPACE/$input_path"
  workspace="$(resolve_path "$GITHUB_WORKSPACE" 2>/dev/null)" \
    || fail_input "Cannot resolve GITHUB_WORKSPACE."
  project="$(resolve_path "$input_path" 2>/dev/null)" \
    || fail_input "Cannot resolve path in GITHUB_WORKSPACE."
  workspace="${workspace%.}"
  project="${project%.}"
  if [[ ! -d "$project" || ( "$project" != "$workspace" && "$project" != "${workspace%/}/"* ) ]]; then
    fail_input "path must resolve to a directory within GITHUB_WORKSPACE."
  fi
}

check_cli() {
  local version
  version="$(vettalon --version)" || return 1
  python3 - "$version" <<'PY' || return 1
import re
import sys

number = r"(0|[1-9][0-9]*)"
identifier = r"[0-9A-Za-z-]+"
match = re.fullmatch(
    rf"vettalon v?{number}\.{number}\.{number}"
    rf"(?:-({identifier}(?:\.{identifier})*))?(?:\+{identifier}(?:\.{identifier})*)?",
    sys.argv[1],
)
if not match:
    sys.exit(1)
major, minor, patch, prerelease = match.groups()
if prerelease and any(re.fullmatch(r"0[0-9]+", part) for part in prerelease.split(".")):
    sys.exit(1)
version = (int(major), int(minor), int(patch))
sys.exit(0 if version > (0, 10, 0) or (version == (0, 10, 0) and not prerelease) else 1)
PY
  vettalon toolchain audit --help >/dev/null 2>&1
}

report_result() {
  local code="$1" report="$2" exists=false
  [[ -z "$report" ]] || exists=true
  printf 'exit-code=%s\nsarif-file=%s\nsarif-exists=%s\n' "$code" "$report" "$exists" >> "$GITHUB_OUTPUT"
}

validate_inputs
if [[ "${1:-}" == --validate ]]; then
  exit 0
fi
[[ "${INPUT_MODE-scan}" == toolchain ]] || fail_input "The audit requires mode: toolchain."

if ! check_cli; then
  echo "::error::Toolchain mode requires Vettalon 0.10.0 or newer with 'vettalon toolchain audit' support." >&2
  report_result 2 ""
  exit 0
fi

parent="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
if ! tmp_dir="$(mktemp -d "${parent%/}/vettalon-toolchain.XXXXXX")"; then
  echo "::error::Cannot create a private directory for the toolchain audit." >&2
  report_result 2 ""
  exit 0
fi
trap 'rm -rf -- "$tmp_dir" || true' EXIT
raw_sarif="$tmp_dir/raw.sarif"
args=(toolchain audit --project "$project" --scope "$scope" --agent "$agent" --format sarif --out "$raw_sarif")
if [[ -n "${INPUT_FAIL_ON-high}" ]]; then
  args+=(--fail-on "${INPUT_FAIL_ON-high}")
fi
if [[ "$allow_incomplete" == true ]]; then
  args+=(--allow-incomplete)
fi
code=0
vettalon "${args[@]}" || code=$?

script_dir="$(dirname -- "${BASH_SOURCE[0]}")"
normalize_args=(--project "$project" --workspace "$workspace")
if [[ "$scope" == project && "$upload_sarif" == true ]]; then
  normalize_args+=(--require-workspace-uris)
fi
if [[ -f "$raw_sarif" && ! -L "$raw_sarif" && -s "$raw_sarif" ]] && \
   python3 "$script_dir/normalize-toolchain-sarif.py" "${normalize_args[@]}" -- "$raw_sarif" "$sarif_file"; then
  report_result "$code" "$sarif_file"
else
  printf '::warning::Toolchain audit did not produce a usable SARIF file (exit code %s).\n' "$code" >&2
  [[ "$code" != 0 ]] || code=2
  report_result "$code" ""
fi
# The composite action uploads the report before propagating the audit status.
