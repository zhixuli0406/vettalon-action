#!/usr/bin/env python3
"""Validate Vettalon SARIF and prepare local and upload reports."""

from collections import Counter
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
from urllib.parse import quote, unquote, urlsplit


REDACTED_URI = "__vettalon_external__/redacted"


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
    if source:
        return 2
    raw_gates = audit["summary"].get("policy")
    gates = [] if raw_gates is None else raw_gates
    if not object_array(gates) or any(type(gate.get("failed")) is not bool for gate in gates):
        raise ValueError("expected scan policy results")
    if (not inputs.policy and len(gates) != len(inputs.gates)) or len(gates) < len(inputs.gates):
        conflict("Scan audit did not report all configured gates.")
    if any(gate["failed"] for gate in gates):
        return 1
    return threshold_verdict(inputs.threshold, (level for level, value in counts.items() if value), code)


def threshold_verdict(threshold, severities, code):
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
        gate = raw.get("properties", {}).get("vettalon", {}).get("verification_gate")
        if gate:
            safe_gate = {key: gate[key] for key in GATE_COUNTS.values() if type(gate.get(key)) is int}
            if gate.get("gate_verdict") in ("pass", "block", "incomplete"):
                safe_gate["gate_verdict"] = gate["gate_verdict"]
            if gate.get("maintainer_confirmed_is_overlapping") is True:
                safe_gate["maintainer_confirmed_is_overlapping"] = True
            run["properties"] = {"vettalon": {"verification_gate": safe_gate}}
    return upload


def publish_report(inputs, outputs, private, scan_audit, audit, code, parent, release):
    doc = load_json(private)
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

        counts = {}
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
            verdict = scan_verdict(scan_audit, runs, inputs, code, release)
            if verdict != (2 if code == 4 else code):
                conflict("Vettalon's exit code disagrees with its scan report.")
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
    except (AttributeError, ValueError, TypeError, KeyError, RecursionError):
        raise ReportError("report-invalid", "Invalid SARIF structure or Vettalon mode metadata.") from None

    upload_dir = None
    try:
        if should_upload:
            upload_dir = Path(tempfile.mkdtemp(prefix="vettalon-upload-", dir=parent))
            write_atomic(upload, upload_dir / "upload.sarif")
        write_atomic(local, inputs.workspace / inputs.destination)
    except (OSError, ValueError, RecursionError):
        if upload_dir:
            (upload_dir / "upload.sarif").unlink(missing_ok=True)
            upload_dir.rmdir()
        raise ReportError("report-invalid", "Could not publish the checked SARIF.") from None

    outputs.update({"exit-code": str(verdict), "sarif-file": inputs.destination})
    outputs["exit-reason"] = ("passed", "threshold-blocked", "result-conflict")[verdict]
    if upload_dir:
        outputs["upload-file"] = str(upload_dir / "upload.sarif")
    for key, value in counts.items():
        outputs["verification-" + key] = str(value)
