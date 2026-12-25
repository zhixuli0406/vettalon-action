#!/usr/bin/env python3
"""Validate Action inputs, run Vettalon and publish the checked result."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import quote

from sarif_report import (
    AST_SLICE_MODES, ReportError, SEVERITIES, is_relative_to, load_json,
    publish_report, redact_secrets, render_job_summary,
)


COMMANDS = {
    "scan": ("scan",),
    "toolchain": ("toolchain", "audit"),
    "deps-check": ("deps-check",),
    "verification-gate": ("verification", "gate"),
}
POLICY_NAME = "vettalon.policy.toml"
UNSET_THRESHOLD = "__vettalon_unset__"
VERIFIED_GATE_RE = re.compile(r"^verified-only(?::(?:low|medium|high|critical))?$")
GATE_STATUSES = frozenset({"candidate", "confirmed", "needs_human", "needs-human"})
GATE_SEVERITIES = frozenset(SEVERITIES) | frozenset({"med", "informational"})


def validate_sarif_destination(value, workspace):
    if not value or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value):
        raise ReportError("invalid-input", "sarif-file must be a non-empty single-line path.")
    requested = Path(value)
    if ".." in requested.parts:
        raise ReportError("invalid-input", "sarif-file cannot include parent directory components.")
    allowed_roots = [workspace]
    runner_temp = os.environ.get("RUNNER_TEMP", "")
    if runner_temp:
        try:
            temp_root = Path(runner_temp).resolve(strict=True)
            if temp_root.is_dir():
                allowed_roots.append(temp_root)
        except (OSError, RuntimeError):
            pass
    candidate = requested if requested.is_absolute() else (workspace / requested)
    try:
        parent_resolved = candidate.parent.resolve(strict=False)
        if not any(is_relative_to(parent_resolved, root) for root in allowed_roots):
            raise ValueError
        if candidate.is_symlink():
            target_resolved = candidate.resolve(strict=False)
            if not any(is_relative_to(target_resolved, root) for root in allowed_roots):
                raise ValueError
        elif candidate.exists() and candidate.is_dir():
            raise ValueError
    except (OSError, RuntimeError, ValueError):
        raise ReportError(
            "invalid-input",
            "sarif-file must resolve inside GITHUB_WORKSPACE or RUNNER_TEMP.",
        ) from None
    return value


def validate_gates(raw_gates):
    gates = []
    normal_gates = []
    verified_gates = []
    for raw in raw_gates.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in line):
            raise ReportError("invalid-input", "Gate conditions cannot contain control characters.")
        if line.startswith("-"):
            raise ReportError("invalid-input", "Gate conditions cannot start with '-'.")
        tokens = line.split()
        if not tokens or any(token.startswith("-") for token in tokens):
            raise ReportError("invalid-input", "Invalid gate condition syntax.")
        if len(tokens) == 1 and tokens[0].lower().startswith("verified-only"):
            if not VERIFIED_GATE_RE.fullmatch(tokens[0].lower()):
                raise ReportError(
                    "invalid-input",
                    "verified-only expects low, medium, high, or critical.",
                )
            gates.append(tokens[0])
            verified_gates.append(tokens[0])
            continue
        has_count = False
        for token in tokens:
            lower = token.lower()
            if lower.startswith("severity>=") or lower.startswith("sev>="):
                level = lower.split(">=", 1)[1]
                if level not in GATE_SEVERITIES:
                    raise ReportError("invalid-input", "Invalid gate severity level.")
            elif lower.startswith("status="):
                raw_statuses = [part for part in lower.split("=", 1)[1].split(",") if part]
                if not raw_statuses or any(part not in GATE_STATUSES for part in raw_statuses):
                    raise ReportError("invalid-input", "Invalid gate status filter.")
            elif lower in ("cross_family", "cross-family"):
                continue
            elif lower.startswith("count>="):
                raw_count = lower.split(">=", 1)[1]
                if not re.fullmatch(r"[0-9]+", raw_count) or int(raw_count) == 0:
                    raise ReportError("invalid-input", "count>= requires a positive integer threshold.")
                has_count = True
            elif lower.startswith("count>"):
                raw_count = lower.split(">", 1)[1]
                if not re.fullmatch(r"[0-9]+", raw_count):
                    raise ReportError("invalid-input", "count> requires a non-negative integer threshold.")
                has_count = True
            else:
                raise ReportError("invalid-input", "Invalid gate condition syntax.")
        if not has_count:
            raise ReportError("invalid-input", "Gate condition requires count>N or count>=N.")
        normalized = " ".join(tokens)
        gates.append(normalized)
        normal_gates.append(normalized)
    return gates, normal_gates, verified_gates


def setting(name, default=""):
    return os.environ.get("INPUT_" + name, default)


def path_input(value, base, reason, description, *, directory=False, contained=False, relative_only=False):
    try:
        if not value or any(c in value for c in "\r\n\0"):
            raise ValueError
        requested = Path(value)
        path = (base / requested).resolve(strict=True)
        if not ((directory is not False and path.is_dir()) or (directory is not True and path.is_file())):
            raise ValueError
        if (contained or (relative_only and not requested.is_absolute())) and not is_relative_to(path, base):
            raise ValueError
    except (ValueError, OSError, RuntimeError):
        raise ReportError(reason, description) from None
    return path


def choice(value, allowed, label):
    if value not in allowed:
        raise ReportError("policy-invalid", f"Invalid {label}.")
    return value


def checkout_sha(workspace):
    result = subprocess.run(
        ["git", "-C", str(workspace), "rev-parse", "--verify", "HEAD"],
        capture_output=True, text=True, check=False,
    )
    value = result.stdout.strip()
    return value if result.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", value) else ""


def repository_policy(value, workspace, mode, severities):
    if ".." in Path(value).parts:
        raise ReportError("policy-invalid", "Policy path cannot include parent directory components.")
    path = path_input(
        value, workspace, "policy-invalid", "Policy must be a file within GITHUB_WORKSPACE.",
        contained=True,
    )
    try:
        relative = (workspace / value).relative_to(workspace)
        parent = workspace
        for part in relative.parts:
            parent = (parent / part).resolve(strict=True)
            if not is_relative_to(parent, workspace):
                raise ValueError
        if relative.name != POLICY_NAME or path.name != POLICY_NAME:
            raise ValueError
    except (ValueError, OSError, RuntimeError):
        raise ReportError("policy-invalid", f"Use a workspace path to {POLICY_NAME}.") from None
    try:
        import tomllib
    except ImportError:
        raise ReportError("policy-invalid", "Repository policy requires Python 3.11 or newer.") from None
    try:
        content = path.read_bytes()
        doc = tomllib.loads(content.decode("utf-8"))
        versions = [doc[name] for name in ("schema_version", "version") if name in doc]
        if not versions or any(type(version) is not int or version != 1 for version in versions):
            raise ValueError
        defaults = doc.get("defaults", {})
        section = doc.get(mode.replace("-", "_"), {})
        if not isinstance(defaults, dict) or not isinstance(section, dict):
            raise ValueError
        keys = ("min_severity", "fail_on") if mode == "verification-gate" else ("fail_on", "min_severity")
        threshold = next((table[key] for table in (section, defaults, doc) for key in keys if key in table), None)
        if threshold is not None:
            choice(threshold, severities, "repository policy threshold")
        confirmed = section.get("allow_maintainer_confirmed", defaults.get("allow_maintainer_confirmed", False))
        if type(confirmed) is not bool:
            raise ValueError
    except (ValueError, OSError):
        raise ReportError("policy-invalid", "Expected a non-empty version 1 policy TOML.") from None
    return path, sha256(content).hexdigest(), threshold, confirmed


def check_organization_policy(workspace):
    policy = setting("ORG_POLICY")
    key = setting("ORG_POLICY_PUBKEY")
    if not policy and not key:
        return
    if not policy or not key:
        raise ReportError("org-policy-unavailable", "Organization policy requires both policy and public key.")
    path_input(policy, workspace, "org-policy-invalid", "Organization policy file is missing or invalid.")
    key_path = path_input(key, workspace, "org-policy-invalid", "Organization public key is missing or invalid.")
    openssl = shutil.which("openssl")
    if not openssl:
        raise ReportError("org-policy-unavailable", "A PEM public key validator is unavailable.")
    checked = subprocess.run(
        [openssl, "pkey", "-pubin", "-inform", "PEM", "-in", str(key_path), "-noout"],
        capture_output=True, check=False,
    )
    if checked.returncode != 0:
        raise ReportError("org-policy-invalid", "Organization policy requires a valid PEM public key.")
    raise ReportError("org-policy-unavailable", "Organization policy signature verification is unavailable.")


class Inputs:
    def __init__(self, workspace):
        self.workspace = workspace
        self.mode = choice(setting("MODE", "scan"), COMMANDS, "mode")
        raw_ast_mode = setting("AST_SLICE_MODE", "off").lower()
        if raw_ast_mode not in AST_SLICE_MODES:
            raise ReportError("invalid-input", "Invalid ast-slice-mode; expected off, shadow, or strict.")
        self.ast_slice_mode = raw_ast_mode
        if self.mode != "scan" and self.ast_slice_mode != "off":
            raise ReportError("invalid-input", "ast-slice-mode requires mode: scan.")
        self.upload = choice(setting("UPLOAD_SARIF", "true").lower(), ("true", "false"), "upload-sarif") == "true"
        raw_install_scanners = setting("INSTALL_SCANNERS", "true").lower()
        if raw_install_scanners not in ("true", "false"):
            raise ReportError("invalid-input", "Invalid install-scanners; expected true or false.")
        self.install_scanners = raw_install_scanners == "true"
        self.scope = choice(setting("TOOLCHAIN_SCOPE", "project"), ("project", "user", "all"), "toolchain-scope")
        self.agent = choice(
            setting("TOOLCHAIN_AGENT", "all"),
            ("all", "claude", "codex", "cursor", "windsurf", "vscode", "gemini", "shared"),
            "toolchain-agent",
        )
        self.allow_incomplete = choice(
            setting("ALLOW_INCOMPLETE", "false"), ("true", "false"), "allow-incomplete",
        ) == "true"
        self.profile = setting("PROFILE", "quick")
        self.config = setting("CONFIG")
        self.gates, self.normal_gates, self.verified_gates = validate_gates(setting("GATES"))
        self.destination = validate_sarif_destination(setting("SARIF_FILE", "vettalon.sarif"), workspace)
        if self.mode != "toolchain" and (self.scope != "project" or self.agent != "all" or self.allow_incomplete):
            raise ReportError("policy-invalid", "Toolchain settings require mode: toolchain.")
        if self.mode == "toolchain" and self.scope != "project" and self.upload:
            raise ReportError("policy-invalid", "User and all toolchain scopes require upload-sarif: 'false'.")
        if self.mode != "scan" and (self.profile not in ("", "quick") or setting("GATES") or self.config):
            raise ReportError("policy-invalid", "profile, gates, and config are scan inputs.")
        if self.mode == "scan":
            choice(self.profile, ("quick", "deep"), "profile")
        if self.config:
            self.config = path_input(
                self.config, workspace, "policy-invalid", "config must name an existing file.",
            )

        raw_project_path = setting("PATH", ".")
        self.project = path_input(
            raw_project_path, workspace, "invalid-input", "path must name a project directory inside GITHUB_WORKSPACE.",
            directory=True, contained=True,
        )
        raw_req = Path(raw_project_path)
        self.project_raw = raw_req if raw_req.is_absolute() else (workspace / raw_req)
        levels = tuple(SEVERITIES) if self.mode in ("scan", "toolchain") else tuple(SEVERITIES)[1:]
        self.requested_threshold = setting("FAIL_ON", UNSET_THRESHOLD)
        self.fail_on = "" if self.requested_threshold == UNSET_THRESHOLD else self.requested_threshold
        if self.fail_on:
            choice(self.fail_on, ("none", *levels), "fail-on")
        self.policy = None
        self.digest = None
        self.policy_threshold = None
        self.policy_confirmed = False
        self.confirmed_override_flag = None
        check_organization_policy(workspace)
        if setting("POLICY"):
            self.policy, self.digest, self.policy_threshold, self.policy_confirmed = repository_policy(
                setting("POLICY"), workspace, self.mode,
                levels if self.mode == "verification-gate" else ("none", *levels),
            )
        default = "none" if self.mode == "scan" and self.gates and self.requested_threshold == "" else "high"
        self.threshold = self.fail_on or ((self.policy_threshold or "policy") if self.policy else default)
        self.threshold_input = bool(self.fail_on or (self.requested_threshold == "" and not self.policy))
        self.audit = None
        self.receipts = []
        self.public_key = None
        self.min_evidence = None
        self.allow_confirmed = False
        self.verification_inputs()

    def verification_inputs(self):
        report = setting("VERIFICATION_REPORT")
        receipts = setting("VERIFICATION_RECEIPTS")
        key = setting("VERIFICATION_PUBLIC_KEY")
        severity = setting("VERIFICATION_MIN_SEVERITY", UNSET_THRESHOLD)
        evidence = setting("VERIFICATION_MIN_EVIDENCE", UNSET_THRESHOLD)
        confirmed = setting("VERIFICATION_ALLOW_MAINTAINER_CONFIRMED", UNSET_THRESHOLD)
        if self.mode != "verification-gate":
            if report or receipts or key or any(value != UNSET_THRESHOLD for value in (severity, evidence, confirmed)):
                raise ReportError("policy-invalid", "Verification inputs require mode: verification-gate.")
            return

        if self.fail_on:
            raise ReportError("policy-invalid", "Use verification-min-severity in verification-gate mode.")
        self.threshold_input = any(value != UNSET_THRESHOLD for value in (severity, evidence, confirmed))
        self.confirmed_input = confirmed
        if confirmed != UNSET_THRESHOLD:
            self.allow_confirmed = choice(
                confirmed, ("true", "false"), "verification-allow-maintainer-confirmed",
            ) == "true"
        if evidence != UNSET_THRESHOLD:
            self.min_evidence = choice(
                evidence, ("differential", "target", "confirmed"), "verification-min-evidence",
            )
        if evidence == "confirmed" and not (
            self.allow_confirmed or (confirmed == UNSET_THRESHOLD and self.policy_confirmed)
        ):
            raise ReportError("policy-invalid", "Confirmed evidence requires maintainer confirmation opt-in.")
        self.severity_input = severity != UNSET_THRESHOLD
        if self.severity_input:
            self.threshold = choice(severity, tuple(SEVERITIES)[1:], "verification-min-severity")
        self.audit = path_input(
            report, self.workspace, "report-missing", "verification-report must name an audit JSON file.",
            relative_only=True,
        )
        receipts = receipts.replace("\r\n", "\n")
        if "\r" in receipts or "\0" in receipts:
            raise ReportError("policy-invalid", "verification-receipts contains invalid path characters.")
        self.receipts = [
            path_input(
                line, self.workspace, "policy-invalid", "verification-receipts must name existing paths.",
                directory=None, relative_only=True,
            )
            for entry in receipts.split("\n") if (line := entry.strip(" \t"))
        ]
        if key:
            self.public_key = path_input(
                key, self.workspace, "policy-invalid", "verification-public-key must name a PEM file.",
                relative_only=True,
            )

    @property
    def policy_source(self):
        if self.policy:
            return "input+repository" if self.threshold_input else "repository"
        return "input" if self.threshold_input else "default"

    @property
    def evidence_basis(self):
        if self.mode == "verification-gate":
            if self.policy and (self.min_evidence is None or self.confirmed_input == UNSET_THRESHOLD):
                return "policy_defined"
            effective_evidence = self.min_evidence or "differential"
            confirmed_enabled = (
                self.allow_confirmed
                or (self.confirmed_input == UNSET_THRESHOLD and self.policy_confirmed)
            )
            if effective_evidence == "confirmed":
                return "v=differential_receipts;block=maintainer_confirmed_only"
            if effective_evidence == "target":
                if confirmed_enabled:
                    return "v=target_or_differential_receipts;block=verified_or_maintainer_confirmed"
                return "v=target_or_differential_receipts;block=verified_only"
            if confirmed_enabled:
                return "v=differential_receipts;block=verified_or_maintainer_confirmed"
            return "v=differential_receipts;block=verified_only"
        if self.mode == "scan":
            if self.policy or self.verified_gates:
                return "policy_defined"
            return "v=differential_receipts;block=verified_only"
        return "unavailable"

    def arguments(self, raw, scan_audit, audit_snapshot):
        args = list(COMMANDS[self.mode])
        if self.mode == "scan":
            args += ["--profile", self.profile, "--sarif", str(raw), "--report", str(scan_audit)]
            if self.config:
                args += ["--config", str(self.config)]
            for gate in self.gates:
                args.append(f"--gate={gate}")
        else:
            args += ["--format", "sarif", "--out", str(raw)]
        if self.mode == "toolchain":
            args += ["--project", str(self.project), "--scope", self.scope, "--agent", self.agent]
            if self.allow_incomplete:
                args.append("--allow-incomplete")
        if self.mode == "verification-gate":
            args += ["--report", str(audit_snapshot)]
            if self.severity_input or not self.policy:
                args += ["--min-severity", self.threshold]
            if self.min_evidence or not self.policy:
                args += ["--min-evidence", self.min_evidence or "differential"]
            for receipt in self.receipts:
                args += ["--receipts", str(receipt)]
            if self.public_key:
                args += ["--require-signed", "--pubkey", str(self.public_key)]
            if self.allow_confirmed:
                args.append("--allow-maintainer-confirmed")
            elif self.confirmed_override_flag:
                args.append(self.confirmed_override_flag)
        elif self.fail_on or (not self.policy and self.requested_threshold != ""):
            args += ["--fail-on", self.threshold]
        if self.policy:
            args += ["--policy", str(self.policy)]
        if self.mode == "scan":
            if self.ast_slice_mode == "shadow":
                args.append("--ast-slice")
            elif self.ast_slice_mode == "strict":
                args += ["--ast-slice", "--ast-slice-strict"]
        if self.mode in ("scan", "deps-check"):
            args += ["--", str(self.project)]
        return args


def cli_version():
    result = subprocess.run(["vettalon", "--version"], capture_output=True, text=True, check=False)
    number = r"(?:0|[1-9][0-9]*)"
    ident = r"[0-9A-Za-z-]+"
    match = re.fullmatch(
        rf"vettalon v?(?P<version>{number}\.{number}\.{number}"
        rf"(?:-(?P<pre>{ident}(?:\.{ident})*))?(?:\+{ident}(?:\.{ident})*)?)",
        result.stdout.strip(),
    )
    if result.returncode or not match or any(
        re.fullmatch(r"0[0-9]+", part) for part in (match["pre"] or "").split(".")
    ):
        raise ReportError("cli-unsupported", "Cannot identify the installed Vettalon CLI.")
    return match["version"]


def require_capability(inputs, version):
    release = tuple(map(int, re.match(r"[0-9]+\.[0-9]+\.[0-9]+", version)[0].split(".")))
    is_prerelease = "-" in version.split("+")[0]
    if inputs.mode == "toolchain":
        if release < (0, 10, 0) or (release == (0, 10, 0) and is_prerelease):
            raise ReportError("cli-unsupported", "Toolchain mode requires Vettalon 0.10.0 or newer.")
    if inputs.ast_slice_mode != "off":
        if release < (0, 15, 0) or is_prerelease:
            raise ReportError("cli-unsupported", "AST slicing requires a stable Vettalon 0.15.0 or newer release.")
    help_result = subprocess.run(
        ["vettalon", *COMMANDS[inputs.mode], "--help"], capture_output=True, text=True, check=False,
    )
    if help_result.returncode:
        raise ReportError("cli-unsupported", "The installed CLI does not support the selected mode.")
    if inputs.policy and not re.search(r"(?m)^\s*(?:-[A-Za-z0-9],\s*)?--policy(?:\s|=|$)", help_result.stdout):
        raise ReportError("cli-unsupported", "The installed CLI does not support --policy for the selected mode.")
    if inputs.ast_slice_mode != "off":
        if not re.search(r"(?m)^\s*(?:-[A-Za-z0-9],\s*)?--ast-slice(?:\s|=|$)", help_result.stdout):
            raise ReportError("cli-unsupported", "The installed CLI does not support --ast-slice.")
        if inputs.ast_slice_mode == "strict" and not re.search(
            r"(?m)^\s*(?:-[A-Za-z0-9],\s*)?--ast-slice-strict(?:\s|=|$)", help_result.stdout,
        ):
            raise ReportError("cli-unsupported", "The installed CLI does not support --ast-slice-strict.")
    if inputs.mode == "verification-gate" and inputs.policy_confirmed and inputs.confirmed_input == "false":
        if re.search(r"(?m)^\s*--no-allow-maintainer-confirmed(?:\s|$)", help_result.stdout):
            inputs.confirmed_override_flag = "--no-allow-maintainer-confirmed"
        elif re.search(r"(?m)^\s*--allow-maintainer-confirmed(?:\s+<|\[?=<)", help_result.stdout):
            inputs.confirmed_override_flag = "--allow-maintainer-confirmed=false"
        else:
            raise ReportError("cli-unsupported", "The installed CLI cannot disable policy maintainer confirmation.")


def report_cli_failure(log, workspace, parent, scratch):
    try:
        with log.open("rb") as handle:
            handle.seek(max(0, log.stat().st_size - 8192))
            tail = handle.read(8192).decode("utf-8", errors="replace")
    except OSError:
        return
    roots = {
        str(workspace), str(Path.home()), parent, scratch, tempfile.gettempdir(),
        os.environ.get("RUNNER_TEMP", ""), os.environ.get("RUNNER_WORKSPACE", ""),
    }
    paths = sorted({path for root in roots if len(root) > 1 for path in (
        root, quote(root, safe="/"), quote(root, safe=""),
        root.replace("\\", "/"), root.replace("\\", "\\\\"),
    )}, key=len, reverse=True)
    tail = redact_secrets(tail)
    lines = []
    for line in tail.splitlines():
        if not re.match(r"\s*(?:error\b|caused by\b|\[vettalon\]|incomplete\b)", line, re.IGNORECASE):
            continue
        if "::" in line:
            continue
        for path in paths:
            line = line.replace(path, "[runner path]")
        line = re.sub(r"(?<![\w/])(?:[A-Za-z]:[\\/]|\\\\|/)[^\s<>]+", "[path]", line)
        line = redact_secrets(line)
        if "PRIVATE KEY" in line.upper():
            continue
        line = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", line)
        lines.append(line.strip()[:240])
    for line in lines[-3:]:
        print(f"[vettalon-action] CLI diagnostic: {line}", file=sys.stderr)


def run_vettalon(inputs, outputs):
    try:
        version = cli_version()
    except OSError:
        raise ReportError("cli-unsupported", "Cannot execute the installed Vettalon CLI.") from None
    outputs["effective-policy-summary"] = json.dumps({
        "mode": inputs.mode,
        "cli_version": version,
        "threshold": inputs.threshold,
        "policy_source": inputs.policy_source,
        "policy_digest": inputs.digest,
        "ast_slice_mode": inputs.ast_slice_mode,
    }, separators=(",", ":"))
    require_capability(inputs, version)
    release = tuple(map(int, re.match(r"[0-9]+\.[0-9]+\.[0-9]+", version)[0].split(".")))
    parent = os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()
    with tempfile.TemporaryDirectory(prefix="vettalon-run-", dir=parent) as scratch:
        private = Path(scratch) / "report.sarif"
        scan_audit = Path(scratch) / "scan.json"
        audit_snapshot = Path(scratch) / "verification.json"
        audit = None
        if inputs.audit:
            shutil.copyfile(inputs.audit, audit_snapshot)
            audit = load_json(audit_snapshot)
            if not isinstance(audit, dict):
                raise ReportError("report-invalid", "Expected a verification audit JSON object.")
        args = inputs.arguments(private, scan_audit, audit_snapshot)
        # Buffer CLI diagnostics before deciding whether to show a failure summary.
        log = Path(scratch) / "cli.log"
        with log.open("wb") as diagnostics:
            print(f"[vettalon-action] Running {inputs.mode}.", file=sys.stderr)
            code = subprocess.run(
                ["vettalon", *args], cwd=inputs.workspace,
                stdout=diagnostics, stderr=subprocess.STDOUT, check=False,
            ).returncode
        if code < 0:
            code = 128 - code
        outputs["raw-exit-code"] = str(code)
        publication_failed = False
        try:
            publish_report(inputs, outputs, private, scan_audit, audit, code, parent, release)
        except ReportError:
            publication_failed = True
            raise
        finally:
            if inputs.ast_slice_mode != "off" and outputs.get("exit-reason") in (
                "ast-slice-syntax-error", "ast-slice-incomplete",
            ):
                print(
                    f"[vettalon-action] AST strict mode failed closed ({outputs['exit-reason']}).",
                    file=sys.stderr,
                )
            elif publication_failed or code in (2, 4) or outputs.get("exit-code") == "2":
                report_cli_failure(log, inputs.workspace, parent, scratch)


def write_step_summary():
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if not summary_file:
        return 0
    total = os.environ.get("SUMMARY_VERIFICATION_TOTAL", "")
    backed = os.environ.get("SUMMARY_VERIFICATION_BACKED", "")
    unverified = os.environ.get("SUMMARY_VERIFICATION_UNVERIFIED", "")
    verification_counts = None
    if total != "" and backed != "" and unverified != "":
        verification_counts = {
            "total-active": total,
            "verified-backed": backed,
            "unverified-denominator": unverified,
        }
    markdown = render_job_summary(
        mode=os.environ.get("SUMMARY_MODE", ""),
        ast_slice_mode=os.environ.get("SUMMARY_AST_SLICE_MODE", "off"),
        tested_sha=os.environ.get("SUMMARY_TESTED_SHA", ""),
        run_attempt=os.environ.get("GITHUB_RUN_ATTEMPT", "1"),
        effective_exit_code=os.environ.get("FINISH_EXIT_CODE", "2"),
        exit_reason=os.environ.get("FINISH_EXIT_REASON", "report-invalid"),
        verification_counts=verification_counts,
        evidence_basis=os.environ.get("SUMMARY_EVIDENCE_BASIS", ""),
        diagnostics_path=os.environ.get("SUMMARY_DIAGNOSTICS_FILE", ""),
        run_id=os.environ.get("GITHUB_RUN_ID", ""),
        expected_invocation_id=os.environ.get("SUMMARY_INVOCATION_ID", ""),
        expected_parent=os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(),
    )
    try:
        with Path(summary_file).open("a", encoding="utf-8") as handle:
            handle.write(markdown)
    except OSError:
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--summary", action="store_true")
    options = parser.parse_args()
    if options.summary:
        return write_step_summary()
    outputs = {
        "raw-exit-code": "",
        "sarif-file": "",
        "tested-sha": "",
        "ast-slice-mode": "off",
        "ast-slice-diagnostics-file": "",
        "ast-slice-invocation-id": "",
        "filtered-out-by-ast-slice": "",
        "verification-evidence-basis": "unavailable",
    }
    try:
        workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
        outputs["tested-sha"] = checkout_sha(workspace)
        if not outputs["tested-sha"]:
            raise ReportError("policy-invalid", "GITHUB_WORKSPACE must contain a Git checkout.")
        inputs = Inputs(workspace)
        outputs["ast-slice-mode"] = inputs.ast_slice_mode
        if not options.preflight:
            run_vettalon(inputs, outputs)
    except ReportError as error:
        outputs.update({"exit-code": "2", "effective-exit-code": "2", "exit-reason": error.reason})
        print(f"::error::{error}", file=sys.stderr)
    except (OSError, RuntimeError, KeyError, ValueError):
        outputs.update({"exit-code": "2", "effective-exit-code": "2", "exit-reason": "report-invalid"})
        print("::error::Could not read, execute, or publish the Vettalon result.", file=sys.stderr)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as handle:
        for name, value in outputs.items():
            handle.write(f"{name}={value}\n")
    return 2 if options.preflight and outputs.get("exit-code") == "2" else 0


if __name__ == "__main__":
    sys.exit(main())
