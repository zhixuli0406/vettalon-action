#!/usr/bin/env python3
"""Validate Vettalon SARIF and prepare local and upload reports."""

from collections import Counter
from copy import deepcopy
import html
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
from urllib.parse import quote, unquote, urlsplit


REDACTED_URI = "__vettalon_external__/redacted"
AST_SLICE_MODES = ("off", "shadow", "strict")
AST_SLICE_STATUSES = ("evaluated", "skipped", "incomplete")
AST_SLICE_INCOMPLETE_REASONS = frozenset({
    "file_too_large",
    "parse_error",
    "encoding_error",
    "depth_limit_exceeded",
    "hop_limit_exceeded",
    "file_limit_exceeded",
    "slice_timeout",
    "scan_budget_exhausted",
    "symlink_escape",
    "path_outside_root",
    "io_error",
    "duplicate_finding_id",
    "dynamic_import_unresolved",
    "ambiguous_import",
})
AST_SLICE_DIAGNOSTIC_REASONS = AST_SLICE_INCOMPLETE_REASONS | frozenset({"unknown_reason"})
EVIDENCE_BASIS_VALUES = frozenset({
    "v=differential_receipts;block=verified_only",
    "v=differential_receipts;block=verified_or_maintainer_confirmed",
    "v=target_or_differential_receipts;block=verified_only",
    "v=target_or_differential_receipts;block=verified_or_maintainer_confirmed",
    "v=differential_receipts;block=maintainer_confirmed_only",
    "policy_defined",
    "unavailable",
})
NON_VERIFIED_TRUST_TIERS = frozenset({"static_only", "refuter_reviewed", "pattern_demo"})
QUALIFYING_TRUST_TIERS = frozenset({
    "differential_verified",
    "target_execution_no_control",
    "maintainer_confirmed",
})
ALL_TRUST_TIERS = NON_VERIFIED_TRUST_TIERS | QUALIFYING_TRUST_TIERS
ACTIVE_FINDING_STATUSES = frozenset({"candidate", "confirmed", "needs_human"})
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
SAFE_ATTEMPT_RE = re.compile(r"^[0-9]{1,8}$")
SAFE_NONCE_RE = re.compile(r"^[0-9a-f]{16}$")
SAFE_SHA_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
SAFE_REASON_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
SUSPICIOUS_PATH_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|password|passwd|credential|private[_-]?key|"
    r"(?:^|/)\.env(?:\.|$)|id_rsa|ghp_[a-z0-9]+|sk-[a-z0-9]+|akia[0-9a-z]{16})"
)
SECRET_REDACTION_RULES = (
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED]",
    ),
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\r?\n[A-Za-z0-9+/=]+)*"),
        "[REDACTED]",
    ),
    (
        re.compile(r"(?:^[A-Za-z0-9+/=]+\r?\n)*-----END [A-Z0-9 ]*PRIVATE KEY-----", re.MULTILINE),
        "[REDACTED]",
    ),
    (re.compile(r"(?i)\b(authorization[ \t]*:[ \t]*)[^\r\n\"'`]+"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:gh[pous]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,})\b"), "[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED]"),
    (re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|xai-[A-Za-z0-9_-]{12,})\b"), "[REDACTED]"),
    (re.compile(r"(?i)\bBearer[ \t]+[^\s\"'`]+"), "[REDACTED]"),
    (
        re.compile(
            r"(?i)\b((?:password|passwd|token|secret|api[_-]?key|access[_-]?token|client[_-]?secret|private[_-]?key)[ \t]*[:=][ \t]*)"
            r"(?:\"[^\"]+\"|'[^']+'|[^\s,;\"'<>]+)"
        ),
        r"\1[REDACTED]",
    ),
)
MAX_SUMMARY_LOCATIONS = 10
MAX_AST_SLICE_COUNT = 1_000_000


def redact_secrets(text):
    """Deterministically replace suspected credentials and tokens with [REDACTED]."""
    if not isinstance(text, str) or not text:
        return text
    redacted = text
    for pattern, replacement in SECRET_REDACTION_RULES:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def is_relative_to(path, base):
    try:
        path.relative_to(base)
    except ValueError:
        return False
    return True


def normalized_uri(uri, project, workspace, home, require_workspace):
    parts = urlsplit(uri)
    if parts.scheme == "file":
        if parts.netloc.lower() not in ("", "localhost") or not parts.path.startswith("/"):
            return REDACTED_URI
        uri = parts.path
    elif parts.scheme or parts.netloc:
        return REDACTED_URI

    try:
        path = unquote(uri, errors="strict")
    except UnicodeDecodeError:
        return REDACTED_URI
    if not path or path.startswith("//") or "\\" in path or "\0" in path:
        return REDACTED_URI
    if path.startswith("~/"):
        candidate = home / path[2:].lstrip("/")
    else:
        candidate = project / path

    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError):
        return REDACTED_URI
    if is_relative_to(resolved, workspace):
        return quote(resolved.relative_to(workspace).as_posix(), safe="/")
    if not require_workspace and is_relative_to(resolved, home):
        return "~/" + quote(resolved.relative_to(home).as_posix(), safe="/")
    return REDACTED_URI


def normalize_location(location, rewrite_uri, known_bases=()):
    if not isinstance(location, dict):
        raise ValueError("invalid artifact location")
    uri = location.get("uri")
    if "uri" in location and not isinstance(uri, str):
        raise ValueError("invalid artifact URI")
    base = location.pop("uriBaseId", None)
    if base is not None and (not isinstance(base, str) or base not in known_bases):
        location["uri"] = REDACTED_URI
    elif uri is not None:
        location["uri"] = rewrite_uri(uri)


def walk_locations(node, rewrite_uri, keys=("artifactLocation",), known_bases=()):
    """Visit artifact locations, including related locations and code flows."""
    if isinstance(node, dict):
        for key, child in node.items():
            if key in keys:
                normalize_location(child, rewrite_uri, known_bases)
            elif key != "properties":
                walk_locations(child, rewrite_uri, keys, known_bases)
    elif isinstance(node, list):
        for child in node:
            walk_locations(child, rewrite_uri, keys, known_bases)


def object_array(value):
    return isinstance(value, list) and all(isinstance(item, dict) for item in value)


def normalize_location_array(locations, rewrite_uri):
    if not object_array(locations):
        raise ValueError("expected an array of SARIF artifact locations")
    for location in locations:
        normalize_location(location, rewrite_uri)


def normalize_run_metadata(run, driver, rewrite_uri, preserve_metadata):
    invocations = run.get("invocations", [])
    extensions = run["tool"].get("extensions", [])
    if not object_array(invocations) or not object_array(extensions):
        raise ValueError("expected arrays of SARIF invocations and tool extensions")
    rules = driver.get("rules", [])
    if not object_array(rules) or any(not isinstance(rule.get("id"), str) or not rule["id"] for rule in rules):
        raise ValueError("expected SARIF rules with identifiers")
    if preserve_metadata:
        return
    for invocation in invocations:
        # Preserve audit properties without copying runner execution metadata.
        for key in ("commandLine", "arguments", "account", "machine", "environmentVariables"):
            invocation.pop(key, None)
        for key in ("workingDirectory", "executableLocation", "stdin", "stdout", "stderr", "stdoutStderr"):
            if key in invocation:
                normalize_location(invocation[key], rewrite_uri)
        normalize_location_array(invocation.get("responseFiles", []), rewrite_uri)
    for component in (driver, *extensions):
        normalize_location_array(component.get("locations", []), rewrite_uri)
    walk_locations(run.get("externalPropertyFileReferences"), rewrite_uri, ("location",))


def has_primary_artifact_uri(locations):
    if not locations:
        return False
    physical = locations[0].get("physicalLocation")
    artifact = physical.get("artifactLocation") if isinstance(physical, dict) else None
    uri = artifact.get("uri") if isinstance(artifact, dict) else None
    return isinstance(uri, str) and bool(uri.strip())


def normalize_report(doc, rewrite_uri, require_workspace, *, preserve_metadata=False, source_root=False):
    if (
        not isinstance(doc, dict)
        or doc.get("version") != "2.1.0"
        or not object_array(doc.get("runs"))
        or not doc["runs"]
    ):
        raise ValueError("expected a SARIF 2.1.0 document with a non-empty runs array")
    for run in doc["runs"]:
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        if not isinstance(driver, dict) or not isinstance(driver.get("name"), str) or not driver["name"].strip():
            raise ValueError("expected a SARIF tool driver name")
        results = run.get("results")
        artifacts = run.get("artifacts", [])
        if not object_array(results) or not object_array(artifacts):
            raise ValueError("expected arrays of SARIF results and artifacts")
        for result in results:
            message = result.get("message")
            if not isinstance(message, dict) or not any(
                isinstance(message.get(key), str) for key in ("text", "markdown", "id")
            ):
                raise ValueError("expected a SARIF result message")
            for key in ("locations", "relatedLocations"):
                if key in result and not object_array(result[key]):
                    raise ValueError("expected an array of SARIF locations")
            if require_workspace and "locations" in result and not has_primary_artifact_uri(result["locations"]):
                raise ValueError("the first SARIF result location must specify an artifact URI")
        # Scan and verification SARIF use SRCROOT for paths relative to the
        # audited project. A custom base declaration cannot redefine it here.
        declared_bases = run.pop("originalUriBaseIds", {})
        if not isinstance(declared_bases, dict):
            raise ValueError("expected a SARIF URI base map")
        known_bases = ("SRCROOT",) if source_root and "SRCROOT" not in declared_bases else ()
        for artifact in artifacts:
            if "location" in artifact:
                normalize_location(artifact["location"], rewrite_uri, known_bases)
        normalize_run_metadata(run, driver, rewrite_uri, preserve_metadata)
        walk_locations(run, rewrite_uri, known_bases=known_bases)


def write_atomic(doc, destination):
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=destination.parent, delete=False
        ) as temporary:
            temporary_path = Path(temporary.name)
            json.dump(doc, temporary, ensure_ascii=False, allow_nan=False, indent=2)
            temporary.write("\n")
        os.replace(temporary_path, destination)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def reject_non_json_number(_value):
    raise ValueError("invalid JSON number")


SEVERITIES = {name: rank for rank, name in enumerate(("info", "low", "medium", "high", "critical"))}
DRIVERS = {
    "scan": "vettalon",
    "toolchain": "vettalon-toolchain",
    "deps-check": "vettalon deps-check",
    "verification-gate": "vettalon",
}
GATE_COUNTS = {
    "total-active": "total_active_findings",
    "verified-backed": "verified_backed_count",
    "unverified-denominator": "unverified_denominator",
    "maintainer-confirmed": "maintainer_confirmed_count",
    "rejected-receipts": "rejected_receipt_count",
}


class ReportError(Exception):
    def __init__(self, reason, message):
        super().__init__(message)
        self.reason = reason


def no_duplicate_keys(pairs):
    doc = {}
    for key, value in pairs:
        if key in doc:
            raise ValueError("duplicate JSON key")
        doc[key] = value
    return doc


def load_json(path):
    try:
        if path.is_symlink():
            raise ValueError("symbolic link")
        if not path.exists():
            raise ReportError("report-missing", "Vettalon did not produce the required report.")
        if not path.is_file():
            raise ValueError("expected a regular file")
        with path.open(encoding="utf-8") as handle:
            return json.load(handle, parse_constant=reject_non_json_number, object_pairs_hook=no_duplicate_keys)
    except (OSError, ValueError, RecursionError):
        raise ReportError("report-invalid", "The report is not a usable JSON file.") from None


def conflict(message):
    raise ReportError("result-conflict", message)


def count(value):
    if type(value) is not int or value < 0:
        raise ValueError("expected a non-negative integer counter")
    return value


def checked_gate(gate):
    counts = {output: count(gate[key]) for output, key in GATE_COUNTS.items()}
    if counts["total-active"] != counts["verified-backed"] + counts["unverified-denominator"]:
        conflict("Verification gate totals disagree with the evidence denominator.")
    if counts["maintainer-confirmed"] > counts["total-active"]:
        conflict("Maintainer-confirmed count exceeds active findings.")
    rejected = gate["rejected_receipts"]
    if not object_array(rejected):
        raise ValueError("expected a rejected receipt ledger")
    if len(rejected) != counts["rejected-receipts"]:
        conflict("Verification gate count disagrees with the rejected receipt ledger.")
    reasons = gate["incomplete_reasons"]
    if not isinstance(reasons, list) or any(not isinstance(reason, str) for reason in reasons):
        raise ValueError("expected incomplete reasons")
    verdict = {"pass": 0, "block": 1, "incomplete": 2}[gate["gate_verdict"]]
    if (verdict == 2) != bool(reasons):
        conflict("Verification gate verdict disagrees with its completeness metadata.")
    return verdict, counts


def sanitize_bounded_location(raw_path, raw_line, workspace, project, project_raw=None):
    if not isinstance(raw_path, str) or type(raw_line) is not int or raw_line <= 0:
        return None
    if not raw_path or len(raw_path) > 240:
        return None
    if any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in raw_path):
        return None
    if "\\" in raw_path or "://" in raw_path or raw_path.startswith(("/", "~")):
        return None
    parts = Path(raw_path).parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        return None
    if SUSPICIOUS_PATH_RE.search(raw_path):
        return None
    try:
        ws = workspace.resolve()
        proj_candidate = project_raw if project_raw is not None else project
        if not proj_candidate.is_absolute():
            proj_candidate = ws / proj_candidate
        if ".." in proj_candidate.parts:
            return None
        if not is_relative_to(proj_candidate, ws):
            return None
        proj_rel = proj_candidate.relative_to(ws)
        if not is_relative_to(proj_candidate.resolve(), ws):
            return None
        current = ws
        for part in proj_rel.parts:
            if part in ("", "."):
                continue
            current = current / part
            if current.is_symlink():
                return None
        for part in parts:
            current = current / part
            if current.is_symlink():
                return None
        resolved = current.resolve()
        if not is_relative_to(resolved, ws):
            return None
        rel = resolved.relative_to(ws).as_posix()
    except (OSError, RuntimeError, ValueError):
        return None
    if not rel or len(rel) > 240 or SUSPICIOUS_PATH_RE.search(rel):
        return None
    return {"path": rel, "line": raw_line}


def bounded_ast_count(value):
    checked = count(value)
    if checked > MAX_AST_SLICE_COUNT:
        raise ValueError("AST slice counter exceeds maximum bound")
    return checked


def validate_ast_slice_summary(raw, *, strict_keys=False):
    if not isinstance(raw, dict):
        raise ValueError("expected an AST slice summary object")
    total_units = bounded_ast_count(raw["total_units"])
    evaluated = bounded_ast_count(raw["evaluated"])
    skipped = bounded_ast_count(raw["skipped"])
    incomplete = bounded_ast_count(raw["incomplete"])
    filtered_out = (
        bounded_ast_count(raw["filtered_out_by_ast_slice"])
        if "filtered_out_by_ast_slice" in raw
        else 0
    )
    if total_units != evaluated + skipped + incomplete:
        conflict("AST slice unit counts disagree with total_units.")
    raw_reasons = raw.get("incomplete_reasons")
    if not isinstance(raw_reasons, dict):
        raise ValueError("expected AST slice incomplete_reasons map")
    reasons = {}
    for reason, occurrences in raw_reasons.items():
        if not isinstance(reason, str) or not reason or len(reason) > 64:
            raise ValueError("invalid AST slice incomplete reason")
        if any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in reason):
            raise ValueError("invalid AST slice incomplete reason control characters")
        if type(occurrences) is not int or occurrences <= 0 or occurrences > MAX_AST_SLICE_COUNT:
            raise ValueError("invalid AST slice incomplete reason count")
        if strict_keys:
            if reason not in AST_SLICE_DIAGNOSTIC_REASONS:
                raise ValueError("non-allowlisted AST slice incomplete reason")
            reasons[reason] = occurrences
        else:
            bucket = reason if reason in AST_SLICE_INCOMPLETE_REASONS else "unknown_reason"
            reasons[bucket] = reasons.get(bucket, 0) + occurrences
            if reasons[bucket] > MAX_AST_SLICE_COUNT:
                raise ValueError("AST slice incomplete reason count exceeds maximum bound")
    if sum(reasons.values()) != incomplete:
        conflict("AST slice incomplete count disagrees with incomplete_reasons.")
    return {
        "total_units": total_units,
        "evaluated": evaluated,
        "skipped": skipped,
        "incomplete": incomplete,
        "filtered_out_by_ast_slice": filtered_out,
        "incomplete_reasons": dict(sorted(reasons.items())),
    }


def validate_ast_slice_audit(audit, workspace, project, project_raw=None):
    raw_ast = audit.get("ast_slice")
    summary = validate_ast_slice_summary(raw_ast, strict_keys=False)
    by_finding = raw_ast.get("by_finding")
    locations = []
    seen = set()
    finding_locations = {}
    if isinstance(audit.get("findings"), list):
        for finding in audit["findings"]:
            if isinstance(finding, dict) and isinstance(finding.get("id"), str):
                finding_locations[finding["id"]] = (finding.get("file"), finding.get("line"))
    if by_finding is not None:
        if not isinstance(by_finding, dict):
            raise ValueError("expected AST slice by_finding map")
        for finding_id, entry in by_finding.items():
            if not isinstance(finding_id, str) or not isinstance(entry, dict):
                raise ValueError("invalid AST slice finding entry")
            if "evidence_kind" in entry and entry["evidence_kind"] != "static_ast_evidence":
                conflict("AST slice evidence_kind must be static_ast_evidence.")
            status = entry.get("status")
            if status not in AST_SLICE_STATUSES:
                raise ValueError("invalid AST slice finding status")
            reason = entry.get("reason")
            if reason is not None and (not isinstance(reason, str) or not reason or len(reason) > 64):
                raise ValueError("invalid AST slice finding reason")
            if len(locations) < MAX_SUMMARY_LOCATIONS:
                candidates = []
                chain = entry.get("chain")
                if isinstance(chain, list):
                    for step in chain:
                        if isinstance(step, dict):
                            candidates.append((step.get("path"), step.get("line")))
                if not candidates and status == "incomplete" and finding_id in finding_locations:
                    candidates.append(finding_locations[finding_id])
                for raw_path, raw_line in candidates:
                    loc = sanitize_bounded_location(raw_path, raw_line, workspace, project, project_raw)
                    if loc is not None:
                        key = (loc["path"], loc["line"])
                        if key not in seen:
                            seen.add(key)
                            locations.append(loc)
                            if len(locations) >= MAX_SUMMARY_LOCATIONS:
                                break
    return summary, locations


def strict_ast_exit_reason(ast_summary):
    reasons = ast_summary.get("incomplete_reasons", {})
    if "parse_error" in reasons:
        return "ast-slice-syntax-error"
    return "ast-slice-incomplete"


def reconcile_run_gate_findings(run, counts):
    results = run.get("results", [])
    reconciled_active = 0
    reconciled_verified = 0
    reconciled_confirmed = 0
    for result in results:
        props = result.get("properties")
        if not isinstance(props, dict):
            raise ValueError("expected SARIF result properties object")
        ast_prop = props.get("vettalon_ast_slice")
        if ast_prop is not None:
            if not isinstance(ast_prop, dict):
                raise ValueError("invalid SARIF result AST slice metadata")
            if "evidence_kind" in ast_prop and ast_prop["evidence_kind"] != "static_ast_evidence":
                conflict("SARIF AST slice evidence_kind must be static_ast_evidence.")
        status = props.get("vettalon.status")
        is_active = status is None or status in ACTIVE_FINDING_STATUSES
        vettalon = props.get("vettalon")
        if is_active:
            if (
                not isinstance(vettalon, dict)
                or "verified_backed" not in vettalon
                or "maintainer_confirmed" not in vettalon
                or "trust_tier" not in vettalon
            ):
                conflict(
                    "Active finding is missing required per-finding verification metadata "
                    "(verified_backed, maintainer_confirmed, trust_tier)."
                )
            vb = vettalon["verified_backed"]
            mc = vettalon["maintainer_confirmed"]
            tier = vettalon["trust_tier"]
            if type(vb) is not bool or type(mc) is not bool:
                raise ValueError("invalid per-finding verification flags")
            if not isinstance(tier, str) or tier not in ALL_TRUST_TIERS:
                conflict("Missing or unrecognized per-finding trust_tier.")
            if vb and tier in NON_VERIFIED_TRUST_TIERS:
                conflict("Static or unverified evidence tier cannot confer verified_backed credit.")
            if tier == "maintainer_confirmed" and not mc:
                conflict("Per-finding maintainer_confirmed trust_tier disagrees with maintainer_confirmed flag.")
            reconciled_active += 1
            if vb:
                reconciled_verified += 1
            if mc:
                reconciled_confirmed += 1
        elif isinstance(vettalon, dict):
            if vettalon.get("verified_backed") is True or vettalon.get("maintainer_confirmed") is True:
                conflict("Closed finding cannot receive verification or confirmation credit.")
    derived_unverified = reconciled_active - reconciled_verified
    if (
        counts["total-active"] != reconciled_active
        or counts["verified-backed"] != reconciled_verified
        or counts["unverified-denominator"] != derived_unverified
        or counts["maintainer-confirmed"] != reconciled_confirmed
    ):
        conflict("Verification gate aggregates disagree with per-finding evidence eligibility.")


def extract_scan_verification_gate(runs, audit):
    active_count = sum(1 for item in audit["findings"] if item.get("status") in ACTIVE_FINDING_STATUSES)
    gate_results = []
    for run in runs:
        run_vettalon = run.get("properties", {}).get("vettalon")
        if isinstance(run_vettalon, dict) and isinstance(run_vettalon.get("verification_gate"), dict):
            verdict, counts = checked_gate(run_vettalon["verification_gate"])
            reconcile_run_gate_findings(run, counts)
            gate_results.append((verdict, counts))
        else:
            for result in run.get("results", []):
                props = result.get("properties")
                if not isinstance(props, dict):
                    continue
                ast_prop = props.get("vettalon_ast_slice")
                if ast_prop is not None:
                    if not isinstance(ast_prop, dict):
                        raise ValueError("invalid SARIF result AST slice metadata")
                    if "evidence_kind" in ast_prop and ast_prop["evidence_kind"] != "static_ast_evidence":
                        conflict("SARIF AST slice evidence_kind must be static_ast_evidence.")
    if not gate_results:
        return None, None
    aggregated = {key: sum(counts[key] for _, counts in gate_results) for key in GATE_COUNTS}
    if aggregated["total-active"] != active_count:
        conflict("Verification gate active findings disagree with scan audit active findings.")
    if active_count == 0 and (
        aggregated["verified-backed"] != 0
        or aggregated["unverified-denominator"] != 0
        or aggregated["maintainer-confirmed"] != 0
    ):
        conflict("Verification gate reports non-zero credits with zero active findings.")
    gate_verdict = max(verdict for verdict, _ in gate_results)
    return aggregated, gate_verdict


def sanitized_env_token(name, pattern, default):
    value = os.environ.get(name, "").strip()
    return value if pattern.fullmatch(value) else default


def create_diagnostics_dir(parent):
    run_id = sanitized_env_token("GITHUB_RUN_ID", SAFE_ID_RE, "local")
    attempt = sanitized_env_token("GITHUB_RUN_ATTEMPT", SAFE_ATTEMPT_RE, "1")
    nonce = secrets.token_hex(8)
    directory = Path(parent) / f"vettalon-diag-{run_id}-a{attempt}-{nonce}"
    directory.mkdir(mode=0o700, exist_ok=False)
    return directory, run_id, attempt, nonce


def validate_diagnostics_payload(payload):
    if not isinstance(payload, dict):
        raise ValueError("diagnostics payload must be a JSON object")
    if payload.get("schema_version") != 1:
        raise ValueError("invalid diagnostics schema_version")
    if payload.get("mode") not in DRIVERS:
        raise ValueError("invalid diagnostics mode")
    if payload.get("ast_slice_mode") not in AST_SLICE_MODES:
        raise ValueError("invalid diagnostics ast_slice_mode")
    sha = payload.get("tested_sha")
    if not isinstance(sha, str) or (sha and not SAFE_SHA_RE.fullmatch(sha)):
        raise ValueError("invalid diagnostics tested_sha")
    if not isinstance(payload.get("run_id"), str) or not SAFE_ID_RE.fullmatch(payload["run_id"]):
        raise ValueError("invalid diagnostics run_id")
    if not isinstance(payload.get("run_attempt"), str) or not SAFE_ATTEMPT_RE.fullmatch(payload["run_attempt"]):
        raise ValueError("invalid diagnostics run_attempt")
    if not isinstance(payload.get("invocation_id"), str) or not SAFE_NONCE_RE.fullmatch(payload["invocation_id"]):
        raise ValueError("invalid diagnostics invocation_id")
    raw_exit = payload.get("raw_exit_code")
    if raw_exit is not None and (type(raw_exit) is not int or raw_exit < 0):
        raise ValueError("invalid diagnostics raw_exit_code")
    effective = payload.get("effective_exit_code")
    if type(effective) is not int or effective not in (0, 1, 2):
        raise ValueError("invalid diagnostics effective_exit_code")
    reason = payload.get("exit_reason")
    if not isinstance(reason, str) or not SAFE_REASON_RE.fullmatch(reason):
        raise ValueError("invalid diagnostics exit_reason")
    gate = payload.get("verification_gate")
    if gate is not None:
        if not isinstance(gate, dict):
            raise ValueError("invalid diagnostics verification_gate")
        n = count(gate["total_active_findings"])
        v = count(gate["verified_backed_count"])
        u = count(gate["unverified_denominator"])
        if n != v + u:
            raise ValueError("diagnostics verification_gate denominator mismatch")
        count(gate["maintainer_confirmed_count"])
        count(gate["rejected_receipt_count"])
        if gate.get("evidence_basis") not in EVIDENCE_BASIS_VALUES or gate.get("static_ast_evidence_excluded") is not True:
            raise ValueError("invalid diagnostics verification_gate evidence classification")
    ast_summary = payload.get("ast_slice_summary")
    if ast_summary is not None:
        validate_ast_slice_summary(ast_summary, strict_keys=True)
    locs = payload.get("bounded_locations")
    if not isinstance(locs, list) or len(locs) > MAX_SUMMARY_LOCATIONS:
        raise ValueError("invalid diagnostics bounded_locations")
    for loc in locs:
        if not isinstance(loc, dict):
            raise ValueError("invalid diagnostics location")
        path = loc.get("path")
        line = loc.get("line")
        if (
            not isinstance(path, str) or not path or len(path) > 240
            or any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in path)
            or "\\" in path or "://" in path or path.startswith(("/", "~"))
            or any(part in ("", ".", "..") for part in Path(path).parts)
            or SUSPICIOUS_PATH_RE.search(path)
            or type(line) is not int or line <= 0
        ):
            raise ValueError("unsafe diagnostics location")
    return payload


def write_ast_diagnostics(
    parent, *, mode, ast_slice_mode, tested_sha, raw_exit_code, effective_exit_code,
    exit_reason, gate_counts=None, evidence_basis="unavailable", ast_summary=None, bounded_locations=(),
):
    directory, run_id, attempt, invocation_id = create_diagnostics_dir(parent)
    gate_payload = None
    if gate_counts is not None:
        basis = evidence_basis if evidence_basis in EVIDENCE_BASIS_VALUES else "unavailable"
        gate_payload = {
            "total_active_findings": gate_counts["total-active"],
            "verified_backed_count": gate_counts["verified-backed"],
            "unverified_denominator": gate_counts["unverified-denominator"],
            "maintainer_confirmed_count": gate_counts["maintainer-confirmed"],
            "rejected_receipt_count": gate_counts["rejected-receipts"],
            "evidence_basis": basis,
            "static_ast_evidence_excluded": True,
        }
    payload = validate_diagnostics_payload({
        "schema_version": 1,
        "mode": mode,
        "ast_slice_mode": ast_slice_mode,
        "tested_sha": tested_sha,
        "run_id": run_id,
        "run_attempt": attempt,
        "invocation_id": invocation_id,
        "raw_exit_code": raw_exit_code,
        "effective_exit_code": effective_exit_code,
        "exit_reason": exit_reason,
        "verification_gate": gate_payload,
        "ast_slice_summary": ast_summary,
        "bounded_locations": list(bounded_locations)[:MAX_SUMMARY_LOCATIONS],
    })
    destination = directory / "ast-diagnostics.json"
    write_atomic(payload, destination)
    return str(destination), invocation_id


def escape_markdown_cell(value):
    cleaned = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(value))
    escaped = html.escape(cleaned, quote=True)
    for ch in ("\\", "|", "`", "[", "]", "(", ")", "*", "_"):
        escaped = escaped.replace(ch, "\\" + ch)
    return escaped


def escape_code_cell(value):
    cleaned = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(value))
    escaped = html.escape(cleaned, quote=True)
    return escaped.replace("|", "\\|").replace("`", "'")


def render_job_summary(
    *, mode, ast_slice_mode, tested_sha, run_attempt, effective_exit_code, exit_reason,
    verification_counts=None, evidence_basis="", diagnostics_path="",
    run_id="", expected_invocation_id="", expected_parent="",
):
    safe_mode = mode if mode in DRIVERS else "unknown"
    safe_ast_mode = ast_slice_mode if ast_slice_mode in AST_SLICE_MODES else "off"
    safe_sha = tested_sha if isinstance(tested_sha, str) and SAFE_SHA_RE.fullmatch(tested_sha) else "unavailable"
    safe_run_id = run_id if isinstance(run_id, str) and SAFE_ID_RE.fullmatch(run_id) else "local"
    safe_attempt = run_attempt if isinstance(run_attempt, str) and SAFE_ATTEMPT_RE.fullmatch(run_attempt) else "1"
    safe_exit = str(effective_exit_code) if str(effective_exit_code) in ("0", "1", "2") else "2"
    safe_reason = exit_reason if isinstance(exit_reason, str) and SAFE_REASON_RE.fullmatch(exit_reason) else "report-invalid"

    ast_summary = None
    bounded_locations = []
    diag_gate = None
    if diagnostics_path and isinstance(expected_invocation_id, str) and SAFE_NONCE_RE.fullmatch(expected_invocation_id):
        try:
            diag_file = Path(diagnostics_path)
            expected_dir_name = f"vettalon-diag-{safe_run_id}-a{safe_attempt}-{expected_invocation_id}"
            if diag_file.name != "ast-diagnostics.json" or diag_file.parent.name != expected_dir_name:
                raise ValueError("diagnostics path does not match current invocation")
            if expected_parent:
                parent_resolved = Path(expected_parent).resolve()
                if not is_relative_to(diag_file.parent.resolve(), parent_resolved):
                    raise ValueError("diagnostics directory outside expected temp root")
            loaded = load_json(diag_file)
            validated = validate_diagnostics_payload(loaded)
            expected_sha = "" if safe_sha == "unavailable" else safe_sha
            if (
                validated["run_id"] != safe_run_id
                or validated["run_attempt"] != safe_attempt
                or validated["invocation_id"] != expected_invocation_id
                or validated["tested_sha"] != expected_sha
                or validated["mode"] != safe_mode
                or validated["ast_slice_mode"] != safe_ast_mode
            ):
                raise ValueError("diagnostics invocation identity mismatch")
            ast_summary = validated["ast_slice_summary"]
            bounded_locations = validated["bounded_locations"]
            diag_gate = validated["verification_gate"]
        except (ReportError, ValueError, OSError, KeyError, TypeError):
            ast_summary = None
            bounded_locations = []
            diag_gate = None

    gate_display = "unavailable"
    counts = None
    if verification_counts is not None:
        try:
            n = count(int(verification_counts["total-active"]))
            v = count(int(verification_counts["verified-backed"]))
            u = count(int(verification_counts["unverified-denominator"]))
            if n == v + u:
                counts = (n, v, u)
        except (KeyError, ValueError, TypeError):
            counts = None
    elif diag_gate is not None:
        counts = (
            diag_gate["total_active_findings"],
            diag_gate["verified_backed_count"],
            diag_gate["unverified_denominator"],
        )

    if counts is not None:
        n, v, u = counts
        coverage = "N/A (0 active findings)" if n == 0 else f"{v}/{n} ({(v * 100.0 / n):.1f}%)"
        gate_display = f"N={n}, V={v}, U={u} (Coverage: {coverage})"
        safe_basis = (
            evidence_basis if evidence_basis in EVIDENCE_BASIS_VALUES and evidence_basis != "unavailable"
            else (
                diag_gate["evidence_basis"]
                if diag_gate is not None and diag_gate.get("evidence_basis") in EVIDENCE_BASIS_VALUES
                else "unavailable"
            )
        )
    else:
        safe_basis = "unavailable"

    rows = [
        ("Mode", f"`{escape_code_cell(safe_mode)}`"),
        ("AST Slice Mode", f"`{escape_code_cell(safe_ast_mode)}`"),
        ("Tested SHA", f"`{escape_code_cell(safe_sha)}`"),
        ("Run Attempt", f"`{escape_code_cell(safe_attempt)}`"),
        ("Effective Exit Code", f"`{escape_code_cell(safe_exit)}`"),
        ("Exit Reason", f"`{escape_code_cell(safe_reason)}`"),
        ("VerifiedGate (`N = V + U`)", f"`{escape_code_cell(gate_display)}`"),
        ("VerifiedGate Evidence & Blocking Policy", f"`{escape_code_cell(safe_basis)}` (`static_ast_evidence` excluded from `V`)"),
    ]
    if safe_ast_mode != "off" or ast_summary is not None:
        if ast_summary is not None:
            filtered_out = ast_summary.get("filtered_out_by_ast_slice", 0)
            summary_text = (
                f"total_units={ast_summary['total_units']}, "
                f"evaluated={ast_summary['evaluated']}, "
                f"skipped={ast_summary['skipped']}, "
                f"incomplete={ast_summary['incomplete']}, "
                f"filtered_out_by_ast_slice={filtered_out}"
            )
            reasons = ast_summary["incomplete_reasons"]
            if reasons:
                reason_text = ", ".join(f"{key}={val}" for key, val in reasons.items())
                summary_text += f" ({reason_text})"
        else:
            summary_text = "unavailable"
        rows.append(("AST Slice Summary", f"`{escape_code_cell(summary_text)}`"))

    lines = [
        "### Vettalon Security Action Summary",
        "",
        "| Field | Value |",
        "| --- | --- |",
    ]
    for label, value in rows:
        lines.append(f"| {label} | {value} |")

    if bounded_locations:
        lines.extend([
            "",
            "| AST Slice Location (Workspace-Relative) | Line |",
            "| --- | --- |",
        ])
        for loc in bounded_locations[:MAX_SUMMARY_LOCATIONS]:
            lines.append(f"| {escape_markdown_cell(loc['path'])} | `{loc['line']}` |")

    lines.extend([
        "",
        "> **Local Runner Execution & Public Repository Visibility:** Scans run locally on your GitHub Actions runner; no source code, AST data, SARIF, or summary is sent to Dudu Technology Ltd. by default. Optional GitHub Code Scanning uploads, `--online` lookups, or `deep` model providers are governed by their respective terms. On public repositories, job summaries are publicly visible, and unprojected local SARIF retains full metadata (`environmentVariables`, `receipt_path`, `snippet`) — do not publish unprojected local SARIF as a public workflow artifact.",
        "> **False-Negative Trade-Off & Unverified != Safe:** Dynamic language features (dynamic `require`/`import`, `eval`, reflection, runtime indirection), generated code, or parser and budget limits may cause missed risks. Reducing alert noise does not guarantee zero false positives or zero false negatives, and items in `unverified_denominator` still require triage.",
        "> **Non-Certification & Break-Glass Policy:** Passing CI is audit-supporting technical evidence only, not vulnerability-free proof, legal advice, or regulatory certification (ISO 27001, SOC 2, EU AI Act, etc.). Blocking enforcement, custom rules, allowlists, and break-glass override policies remain customer-owned.",
        "",
    ])
    return "\n".join(lines)


def report_state(properties, prefix=""):
    status = properties.get(prefix + "run_status")
    legacy = properties.get(prefix + "incomplete")
    reason = properties.get(prefix + "incomplete_reason")
    if status is not None and status not in ("complete", "incomplete"):
        raise ValueError("invalid run status")
    if legacy is not None and type(legacy) is not bool:
        raise ValueError("invalid legacy incomplete flag")
    if reason is not None and (not isinstance(reason, str) or not reason):
        raise ValueError("invalid incomplete reason")
    signals = {value for value in (
        status == "incomplete" if status is not None else None,
        legacy,
        True if reason is not None else None,
    ) if value is not None}
    if len(signals) > 1:
        conflict("Run completeness signals disagree.")
    return next(iter(signals), None)


def scan_severity_counts(audit, runs, release):
    summary = audit["summary"]
    include_needs_human = summary.get("gate_includes_needs_human", False)
    if type(include_needs_human) is not bool:
        raise ValueError("invalid needs-human setting")
    eligible = dict.fromkeys(SEVERITIES, 0)
    needs_human = dict.fromkeys(SEVERITIES, 0)
    expected = Counter()
    # Older SARIF releases expose only the coarser SARIF severity level.
    exact_severity = release >= (0, 3, 0)
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    statuses = {"candidate", "confirmed", "needs_human", "refuted", "suppressed"}
    scanner_engines = {"semgrep", "gitleaks", "cargo-audit", "osv-scanner"}
    for finding in audit["findings"]:
        severity = finding["severity"]
        status = finding["status"]
        engine = finding["source_engine"]
        if status not in statuses or severity not in levels:
            raise ValueError("invalid scan finding status or severity")
        expected[(
            finding["rule_id"], finding["root_fingerprint"], engine, status, levels[severity],
            severity if exact_severity else None,
        )] += 1
        outside_scope = engine in scanner_engines and any(
            item.get("kind") == "scope_note" and item.get("source") == "diff_scope"
            and item.get("detail") == "outside_diff_scope"
            for item in finding.get("evidence", [])
        )
        if outside_scope:
            continue
        if status in ("candidate", "confirmed") or (status == "needs_human" and include_needs_human):
            eligible[severity] += 1
        elif status == "needs_human":
            needs_human[severity] += 1

    actual = Counter()
    for run in runs:
        for result in run["results"]:
            props = result["properties"]
            actual[(
                result["ruleId"], result["partialFingerprints"]["vettalonRootCause/v1"],
                props["vettalon.engine"], props["vettalon.status"], result["level"],
                props.get("vettalon.severity") if exact_severity else None,
            )] += 1
    if expected != actual:
        conflict("Scan audit findings disagree with SARIF results.")
    for key, derived in (("by_severity", eligible), ("needs_human_by_severity", needs_human)):
        if key == "needs_human_by_severity" and key not in summary:
            continue
        if derived != {level: count(summary[key][level]) for level in SEVERITIES}:
            conflict("Scan severity counts disagree with eligible findings.")
    return eligible


def scan_verdict(path, runs, inputs, code, release):
    # Scan SARIF's embedded verification verdict covers evidence filtering.
    # The accompanying audit records the actual scan severity and custom gates.
    audit = load_json(path)
    total = count(audit["summary"]["total_findings"])
    if not object_array(audit["findings"]):
        raise ValueError("expected audit findings")
    if total != len(audit["findings"]) or total != sum(len(run["results"]) for run in runs):
        conflict("Scan audit and SARIF finding counts disagree.")
    source = report_state(audit)
    states = [report_state(run["properties"], "vettalon.") for run in runs]
    if source is None or any(state is None for state in states):
        raise ValueError("expected scan completeness metadata")
    if any(state != source for state in states):
        conflict("Scan audit and SARIF completeness disagree.")
    counts = scan_severity_counts(audit, runs, release)
    gate_counts, gate_verdict = extract_scan_verification_gate(runs, audit)
    gate_incomplete = gate_verdict == 2

    ast_summary = None
    ast_locations = []
    if inputs.ast_slice_mode != "off":
        ast_summary, ast_locations = validate_ast_slice_audit(
            audit, inputs.workspace, inputs.project, getattr(inputs, "project_raw", None),
        )
        raw_audit_reasons = audit["ast_slice"]["incomplete_reasons"]
        for run in runs:
            run_vettalon = run.get("properties", {}).get("vettalon")
            if not isinstance(run_vettalon, dict) or "ast_slice" not in run_vettalon:
                raise ValueError("expected AST slice summary in scan SARIF")
            sarif_ast = validate_ast_slice_summary(run_vettalon["ast_slice"], strict_keys=False)
            if sarif_ast != ast_summary or run_vettalon["ast_slice"].get("incomplete_reasons") != raw_audit_reasons:
                conflict("Scan audit and SARIF AST slice summaries disagree.")

    if (
        inputs.ast_slice_mode == "strict"
        and ast_summary is not None
        and ast_summary["incomplete"] > 0
        and code == 2
        and not gate_incomplete
    ):
        return (
            2,
            strict_ast_exit_reason(ast_summary),
            None if source else gate_counts,
            ast_summary,
            ast_locations,
        )
    if source or gate_incomplete:
        return 2, "result-conflict", None, ast_summary, ast_locations
    if inputs.ast_slice_mode == "strict" and ast_summary is not None and ast_summary["incomplete"] > 0:
        return 2, strict_ast_exit_reason(ast_summary), gate_counts, ast_summary, ast_locations

    normal_gates = getattr(inputs, "normal_gates", inputs.gates)
    verified_gates = getattr(inputs, "verified_gates", [])
    raw_gates = audit["summary"].get("policy")
    gates = [] if raw_gates is None else raw_gates
    if not object_array(gates) or any(type(gate.get("failed")) is not bool for gate in gates):
        raise ValueError("expected scan policy results")
    if (not inputs.policy and len(gates) != len(normal_gates)) or len(gates) < len(normal_gates):
        conflict("Scan audit did not report all configured gates.")
    if total == 0 and any(gate["failed"] for gate in gates):
        conflict("Scan custom gate cannot fail with zero findings.")
    verified_blocked = False
    if verified_gates:
        if gate_verdict is None:
            conflict("Scan audit did not report verification_gate for configured verified-only gate.")
        if total == 0 and gate_verdict == 1:
            conflict("Verification gate cannot block with zero findings.")
        verified_blocked = gate_verdict == 1
    if any(gate["failed"] for gate in gates) or verified_blocked:
        return 1, "threshold-blocked", gate_counts, ast_summary, ast_locations
    verdict = threshold_verdict(inputs.threshold, (level for level, value in counts.items() if value), code)
    reason = "threshold-blocked" if verdict == 1 else "passed"
    return verdict, reason, gate_counts, ast_summary, ast_locations


def threshold_verdict(threshold, severities, code):
    severities = tuple(severities)
    if not severities:
        return 0
    if threshold == "policy":
        # The CLI applies the policy's unresolved threshold. Limit this
        # delegation to severity exits after independently validating evidence.
        return code if code in (0, 1) else 0
    return int(threshold != "none" and any(
        SEVERITIES[severity] >= SEVERITIES[threshold] for severity in severities
    ))


def audit_signals(run, inputs):
    invocations = run["invocations"]
    if not object_array(invocations) or not invocations:
        raise ValueError("expected audit invocations")
    incomplete = False
    failed = False
    for invocation in invocations:
        properties = invocation["properties"]
        complete = properties["complete"]
        rules = properties["rules_version"]
        successful = invocation["executionSuccessful"]
        reasons = properties["incomplete_reasons"]
        if (
            type(complete) is not bool or type(successful) is not bool
            or not isinstance(rules, str) or not rules.strip()
            or not isinstance(reasons, list) or any(not isinstance(reason, str) for reason in reasons)
        ):
            raise ValueError("expected audit completeness and rule version")
        if complete == bool(reasons):
            conflict("Audit completeness and incomplete reasons disagree.")
        if inputs.mode == "deps-check" and properties["online"] is not False:
            conflict("Dependency check did not report an offline run.")
        incomplete |= not complete
        failed |= not successful
    severities = [item["properties"]["severity"] for item in run["results"]]
    if any(severity not in SEVERITIES for severity in severities):
        raise ValueError("invalid audit finding severity")
    return incomplete, failed, severities


def verification_verdict(audit, runs, code):
    source = report_state(audit)
    gate_results = []
    for run in runs:
        props = run["properties"]
        state = report_state(props, "vettalon.")
        gate = props["vettalon"]["verification_gate"]
        verdict, counts = checked_gate(gate)
        reconcile_run_gate_findings(run, counts)
        if source is not None and state is not None and source != state:
            conflict("Verification audit and SARIF run completeness disagree.")
        if (source is True or state is True) and verdict != 2:
            conflict("An incomplete verification audit cannot pass or block on severity.")
        if (source is False or state is False) and any(
            reason.startswith("report:") for reason in gate["incomplete_reasons"]
        ):
            conflict("Verification gate reports an incomplete source despite a complete audit.")
        gate_results.append((verdict, counts))
    verdict = max(gate_code for gate_code, _ in gate_results)
    if verdict != code:
        conflict("Vettalon's exit code disagrees with its verification report.")
    return verdict, {key: sum(counts[key] for _, counts in gate_results) for key in GATE_COUNTS}


SAFE_PROPERTIES = {"tags", "precision", "problem.severity", "security-severity"}
RUN_UPLOAD_FIELDS = {
    "tool", "results", "artifacts", "taxonomies", "language", "defaultEncoding", "originalUriBaseIds",
}
INVOCATION_UPLOAD_FIELDS = {"executionSuccessful"}


def scrub_properties(node):
    """Keep Code Scanning rule annotations and discard private property bags."""
    if isinstance(node, dict):
        for key in list(node):
            if key == "properties":
                properties = node.pop(key)
                if isinstance(properties, dict):
                    safe = {name: properties[name] for name in SAFE_PROPERTIES if name in properties}
                    if safe:
                        node[key] = safe
            elif key in {"contents", "snippet", "environmentVariables", "receipt_path"}:
                del node[key]
            else:
                scrub_properties(node[key])
    elif isinstance(node, list):
        for item in node:
            scrub_properties(item)


def redact_uploaded_messages(node):
    """Redact suspected secrets/tokens from uploaded SARIF message text, markdown, and arguments."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("message", "shortDescription", "fullDescription") and isinstance(value, dict):
                for field in ("text", "markdown"):
                    if isinstance(value.get(field), str):
                        value[field] = redact_secrets(value[field])
                if isinstance(value.get("arguments"), list):
                    value["arguments"] = [
                        redact_secrets(arg) if isinstance(arg, str) else arg
                        for arg in value["arguments"]
                    ]
                for sub_key, sub_val in value.items():
                    if sub_key not in ("text", "markdown", "arguments"):
                        redact_uploaded_messages(sub_val)
            else:
                redact_uploaded_messages(value)
    elif isinstance(node, list):
        for item in node:
            redact_uploaded_messages(item)


def upload_projection(document):
    upload = {key: deepcopy(document[key]) for key in ("version", "$schema", "runs") if key in document}
    for raw, run in zip(document["runs"], upload["runs"]):
        for key in list(run.keys() - RUN_UPLOAD_FIELDS):
            del run[key]
        scrub_properties(run)
        if "invocations" in raw:
            run["invocations"] = [
                {name: item[name] for name in INVOCATION_UPLOAD_FIELDS if name in item}
                for item in raw["invocations"]
            ]
        redact_uploaded_messages(run)
        raw_vettalon = raw.get("properties", {}).get("vettalon")
        if isinstance(raw_vettalon, dict):
            safe_vettalon = {}
            gate = raw_vettalon.get("verification_gate")
            if isinstance(gate, dict):
                safe_gate = {key: gate[key] for key in GATE_COUNTS.values() if type(gate.get(key)) is int}
                if gate.get("gate_verdict") in ("pass", "block", "incomplete"):
                    safe_gate["gate_verdict"] = gate["gate_verdict"]
                if gate.get("maintainer_confirmed_is_overlapping") is True:
                    safe_gate["maintainer_confirmed_is_overlapping"] = True
                if safe_gate:
                    safe_vettalon["verification_gate"] = safe_gate
            raw_ast = raw_vettalon.get("ast_slice")
            if isinstance(raw_ast, dict):
                try:
                    safe_vettalon["ast_slice"] = validate_ast_slice_summary(raw_ast, strict_keys=False)
                except (ReportError, ValueError, TypeError, KeyError):
                    pass
            if safe_vettalon:
                run["properties"] = {"vettalon": safe_vettalon}
    return upload


def try_extract_strict_audit_fallback(inputs, scan_audit):
    if inputs.mode != "scan" or inputs.ast_slice_mode != "strict":
        return None, [], None
    try:
        audit = load_json(scan_audit)
        if not isinstance(audit, dict):
            return None, [], None
        ast_summary, ast_locations = validate_ast_slice_audit(
            audit, inputs.workspace, inputs.project, getattr(inputs, "project_raw", None),
        )
        if ast_summary["incomplete"] > 0:
            return ast_summary, ast_locations, strict_ast_exit_reason(ast_summary)
    except (ReportError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return None, [], None
    return None, [], None


def record_ast_diagnostics(outputs, parent, **kwargs):
    ast_summary = kwargs.get("ast_summary")
    if isinstance(ast_summary, dict) and "filtered_out_by_ast_slice" in ast_summary:
        outputs["filtered-out-by-ast-slice"] = str(ast_summary["filtered_out_by_ast_slice"])
    try:
        diag_path, invocation_id = write_ast_diagnostics(parent, **kwargs)
        outputs["ast-slice-diagnostics-file"] = diag_path
        outputs["ast-slice-invocation-id"] = invocation_id
    except (OSError, ValueError):
        outputs["ast-slice-diagnostics-file"] = ""
        outputs["ast-slice-invocation-id"] = ""


def publish_report(inputs, outputs, private, scan_audit, audit, code, parent, release):
    ast_enabled = inputs.mode == "scan" and inputs.ast_slice_mode != "off"
    try:
        doc = load_json(private)
    except ReportError as error:
        if ast_enabled:
            ast_summary, ast_locations, strict_reason = (
                try_extract_strict_audit_fallback(inputs, scan_audit) if code == 2 else (None, [], None)
            )
            effective_reason = strict_reason or error.reason
            record_ast_diagnostics(
                outputs, parent,
                mode=inputs.mode,
                ast_slice_mode=inputs.ast_slice_mode,
                tested_sha=outputs.get("tested-sha", ""),
                raw_exit_code=code,
                effective_exit_code=2,
                exit_reason=effective_reason,
                gate_counts=None,
                evidence_basis="unavailable",
                ast_summary=ast_summary,
                bounded_locations=ast_locations,
            )
            if strict_reason:
                outputs.update({
                    "exit-code": "2",
                    "effective-exit-code": "2",
                    "exit-reason": strict_reason,
                    "sarif-file": "",
                })
                return
        raise

    exit_reason = None
    ast_summary = None
    ast_locations = []
    counts = {}
    try:
        local = deepcopy(doc)

        def uri_rewriter(uri, strict):
            if inputs.mode == "scan" and not is_relative_to(inputs.project, inputs.workspace) and not strict:
                return uri
            return normalized_uri(uri, inputs.project, inputs.workspace, Path.home().resolve(), strict)

        source_root = inputs.mode in ("scan", "verification-gate")
        normalize_report(
            local, lambda uri: uri_rewriter(uri, False), False,
            preserve_metadata=True, source_root=source_root,
        )
        runs = doc["runs"]
        if any(run["tool"]["driver"]["name"] != DRIVERS[inputs.mode] for run in runs):
            raise ValueError("unexpected Vettalon tool driver")
        if code not in (0, 1, 2) and not (inputs.mode == "scan" and code == 4):
            conflict("Vettalon returned a status outside the mode's exit code contract.")

        if inputs.mode == "verification-gate":
            sha = outputs["tested-sha"]
            if (audit.get("repo_commit") is not None and audit["repo_commit"] != sha) or any(
                any(value is not None and value != sha for value in (
                    run["properties"].get("repo_commit"),
                    run["properties"]["vettalon"].get("repo_commit"),
                    run["properties"]["vettalon"]["verification_gate"].get("repo_commit"),
                ))
                for run in runs
            ):
                conflict("Verification evidence commit does not match the tested checkout.")
            verdict, counts = verification_verdict(audit, runs, code)
        elif inputs.mode == "scan":
            verdict, exit_reason, scan_counts, ast_summary, ast_locations = scan_verdict(
                scan_audit, runs, inputs, code, release,
            )
            if verdict != (2 if code == 4 else code):
                conflict("Vettalon's exit code disagrees with its scan report.")
            if scan_counts is not None:
                counts = scan_counts
        else:
            signals = [audit_signals(run, inputs) for run in runs]
            incomplete = any(item[0] for item in signals)
            failed = any(item[1] for item in signals)
            severities = [severity for _, _, findings in signals for severity in findings]
            if inputs.mode == "deps-check" and not severities:
                # A severity threshold cannot block an empty dependency report.
                blocked = 0
            else:
                blocked = threshold_verdict(inputs.threshold, severities, code)
            strict_incomplete = incomplete and not inputs.allow_incomplete
            # The dependency CLI returns a severity exit on incomplete coverage
            # and reserves raw 2 for execution errors.
            expected = 2 if failed or (strict_incomplete and inputs.mode != "deps-check") else blocked
            if code != expected:
                conflict("Vettalon's exit code disagrees with its audit report.")
            # A local opt-in does not make incomplete coverage safe to upload.
            verdict = 2 if failed or strict_incomplete or (incomplete and inputs.upload) else blocked
        should_upload = inputs.upload and verdict in (0, 1)
        if should_upload:
            upload = upload_projection(doc)
            normalize_report(
                upload, lambda uri: uri_rewriter(uri, True), inputs.mode == "toolchain",
                source_root=source_root,
            )
    except ReportError as error:
        if ast_enabled:
            fallback_summary, fallback_locations, strict_reason = (
                try_extract_strict_audit_fallback(inputs, scan_audit)
                if code == 2 and error.reason == "report-invalid"
                else (None, [], None)
            )
            effective_reason = strict_reason or error.reason
            record_ast_diagnostics(
                outputs, parent,
                mode=inputs.mode,
                ast_slice_mode=inputs.ast_slice_mode,
                tested_sha=outputs.get("tested-sha", ""),
                raw_exit_code=code,
                effective_exit_code=2,
                exit_reason=effective_reason,
                gate_counts=None,
                evidence_basis="unavailable",
                ast_summary=fallback_summary,
                bounded_locations=fallback_locations,
            )
            if strict_reason:
                outputs.update({
                    "exit-code": "2",
                    "effective-exit-code": "2",
                    "exit-reason": strict_reason,
                    "sarif-file": "",
                })
                return
        raise
    except (AttributeError, ValueError, TypeError, KeyError, RecursionError):
        if ast_enabled:
            fallback_summary, fallback_locations, strict_reason = (
                try_extract_strict_audit_fallback(inputs, scan_audit) if code == 2 else (None, [], None)
            )
            effective_reason = strict_reason or "report-invalid"
            record_ast_diagnostics(
                outputs, parent,
                mode=inputs.mode,
                ast_slice_mode=inputs.ast_slice_mode,
                tested_sha=outputs.get("tested-sha", ""),
                raw_exit_code=code,
                effective_exit_code=2,
                exit_reason=effective_reason,
                gate_counts=None,
                evidence_basis="unavailable",
                ast_summary=fallback_summary,
                bounded_locations=fallback_locations,
            )
            if strict_reason:
                outputs.update({
                    "exit-code": "2",
                    "effective-exit-code": "2",
                    "exit-reason": strict_reason,
                    "sarif-file": "",
                })
                return
        raise ReportError("report-invalid", "Invalid SARIF structure or Vettalon mode metadata.") from None

    if exit_reason is None:
        exit_reason = ("passed", "threshold-blocked", "result-conflict")[verdict]

    basis = getattr(inputs, "evidence_basis", "unavailable") if counts else "unavailable"
    upload_dir = None
    try:
        if should_upload:
            upload_dir = Path(tempfile.mkdtemp(prefix="vettalon-upload-", dir=parent))
            write_atomic(upload, upload_dir / "upload.sarif")
        write_atomic(local, inputs.workspace / inputs.destination)
        if ast_enabled:
            diag_path, invocation_id = write_ast_diagnostics(
                parent,
                mode=inputs.mode,
                ast_slice_mode=inputs.ast_slice_mode,
                tested_sha=outputs.get("tested-sha", ""),
                raw_exit_code=code,
                effective_exit_code=verdict,
                exit_reason=exit_reason,
                gate_counts=counts or None,
                evidence_basis=basis,
                ast_summary=ast_summary,
                bounded_locations=ast_locations,
            )
            outputs["ast-slice-diagnostics-file"] = diag_path
            outputs["ast-slice-invocation-id"] = invocation_id
            if ast_summary is not None:
                outputs["filtered-out-by-ast-slice"] = str(ast_summary["filtered_out_by_ast_slice"])
    except (OSError, ValueError, RecursionError):
        if upload_dir:
            (upload_dir / "upload.sarif").unlink(missing_ok=True)
            upload_dir.rmdir()
        raise ReportError("report-invalid", "Could not publish the checked SARIF.") from None

    outputs.update({
        "exit-code": str(verdict),
        "effective-exit-code": str(verdict),
        "sarif-file": inputs.destination,
        "exit-reason": exit_reason,
        "verification-evidence-basis": basis,
    })
    if upload_dir:
        outputs["upload-file"] = str(upload_dir / "upload.sarif")
    for key, value in counts.items():
        outputs["verification-" + key] = str(value)
