#!/usr/bin/env bash
# Run the Action stages and propagate the result after SARIF upload.
set -euo pipefail

result() {
  printf 'exit-code=%s\nexit-reason=%s\n' "$1" "$2" >> "$GITHUB_OUTPUT"
}

emit_tested_sha() {
  local tested_sha
  tested_sha="$(git -C "${GITHUB_WORKSPACE:-.}" rev-parse --verify HEAD 2>/dev/null)" || tested_sha=''
  tested_sha="${tested_sha//$'\r'/}"
  if [[ ! "$tested_sha" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]]; then
    tested_sha=''
  fi
  printf 'tested-sha=%s\nraw-exit-code=\nsarif-file=\n' "$tested_sha" >> "$GITHUB_OUTPUT"
}

case "${1:-}" in
  --preflight)
    if [[ "${RUNNER_OS:-}" != Linux && "${RUNNER_OS:-}" != macOS ]]; then
      emit_tested_sha
      result 2 unsupported-os
      echo "::error::Vettalon requires a Linux or macOS runner."
      exit 2
    fi
    if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))'; then
      emit_tested_sha
      result 2 cli-unsupported
      echo "::error::Vettalon Action requires Python 3.8 or newer."
      exit 2
    fi
    ;;
  --finish)
    code="${RUN_CODE:-${PREFLIGHT_CODE:-2}}"
    reason="${RUN_REASON:-${PREFLIGHT_REASON:-report-invalid}}"
    if [[ "${SCANNERS_OUTCOME:-}" == failure || "${INSTALL_OUTCOME:-}" == failure ]]; then
      code=2
      reason=install-failed
    elif [[ -n "${RUN_OUTCOME:-}" && "${RUN_OUTCOME}" != success && "${RUN_OUTCOME}" != skipped ]]; then
      code=2
      if [[ -z "${RUN_REASON:-}" || "$reason" == passed || "$reason" == threshold-blocked ]]; then
        reason=report-invalid
      fi
    elif [[ "$code" != 2 && -n "${UPLOAD_FILE:-}" && "${UPLOAD_OUTCOME:-}" != success ]]; then
      code=2
      reason=upload-failed
    elif [[ "${UPLOAD_OUTCOME:-}" == failure || "${UPLOAD_OUTCOME:-}" == cancelled ]]; then
      code=2
      reason=upload-failed
    fi
    result "$code" "$reason"
    if [[ -n "${UPLOAD_FILE:-}" ]] &&
       ! { rm -f -- "$UPLOAD_FILE" && rmdir -- "${UPLOAD_FILE%/*}"; } 2>/dev/null; then
      echo "::warning::Could not remove the temporary SARIF upload files."
    fi
    if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
      if ! FINISH_EXIT_CODE="$code" FINISH_EXIT_REASON="$reason" \
          python3 -B "$(dirname -- "${BASH_SOURCE[0]}")/run_action.py" --summary; then
        echo "::warning::Could not write the Vettalon job summary."
      fi
    fi
    if [[ "$code" != 0 ]]; then
      echo "::error::Vettalon Action finished with exit code $code ($reason)."
    fi
    exit "$code"
    ;;
esac

exec python3 -B "$(dirname -- "${BASH_SOURCE[0]}")/run_action.py" "$@"
