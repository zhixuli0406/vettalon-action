"""Tests for action input validation, audit execution, and SARIF path handling."""

import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import re
import os
from pathlib import Path
from shutil import which
import tarfile
import threading
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import quote


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
from run_action import Inputs
from sarif_report import (
    ReportError, load_json, normalize_report, normalized_uri, redact_secrets,
    upload_projection, write_atomic,
)

REDACTED = "__vettalon_external__/redacted"


def artifact_location(uri):
    return {"uri": uri}


def physical_location(uri):
    return {
        "physicalLocation": {
            "artifactLocation": artifact_location(uri),
            "region": {"startLine": 7},
        },
    }


def sarif_document(uri="AGENTS.md"):
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "vettalon-toolchain"}},
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "complete": False,
                            "incomplete_reasons": ["unreadable"],
                            "rules_version": "tc-rules-4",
                        },
                    },
                ],
                "results": [
                    {
                        "ruleId": "ST005",
                        "level": "note",
                        "message": {"text": "Synthetic finding"},
                        "properties": {"detail": "preserve me"},
                        "locations": [physical_location(uri)],
                        "relatedLocations": [physical_location(uri)],
                    },
                ],
                "artifacts": [{"location": artifact_location(uri)}],
            },
        ],
    }


class ScriptTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.home = self.root / "runner-home"
        self.workspace = self.home / "repo"
        self.project = self.workspace / "test project"
        self.project.mkdir(parents=True)
        self.source = self.root / "raw.sarif"
        self.output = self.root / "final.sarif"

    def normalize(self, *, project=None, strict=True):
        try:
            doc = load_json(self.source)
            normalize_report(doc, lambda uri: normalized_uri(
                uri, project or self.project, self.workspace, self.home, strict,
            ), strict)
            write_atomic(doc, self.output)
        except (ReportError, ValueError, OSError) as error:
            return SimpleNamespace(returncode=2, stderr=str(error))
        return SimpleNamespace(returncode=0, stderr="")


class NormalizeToolchainSarifTests(ScriptTest):
    def assert_normalized_uri(self, uri, expected, **kwargs):
        original = sarif_document(uri)
        self.source.write_text(json.dumps(original), encoding="utf-8")
        result = self.normalize(**kwargs)
        self.assertEqual(result.returncode, 0, result.stderr)
        old_run = original["runs"][0]
        new_run = json.loads(self.output.read_text(encoding="utf-8"))["runs"][0]
        self.assertEqual(new_run["invocations"], old_run["invocations"])
        old_result = old_run["results"][0]
        new_result = new_run["results"][0]
        for key in ("ruleId", "level", "message", "properties"):
            self.assertEqual(new_result[key], old_result[key])
        for key in ("locations", "relatedLocations"):
            location = new_result[key][0]["physicalLocation"]
            self.assertEqual(location["artifactLocation"]["uri"], expected)
            self.assertEqual(location["region"]["startLine"], 7)
        self.assertEqual(new_run["artifacts"][0]["location"]["uri"], expected)

    def test_workspace_root(self):
        self.assert_normalized_uri(".vscode/tasks.json", ".vscode/tasks.json", project=self.workspace)

    def test_subdirectory_relative_and_encoded_names(self):
        uri = quote("caf\u00e9 100%20.json")
        self.assert_normalized_uri(uri, f"test%20project/{uri}")
        self.assert_normalized_uri("100%.json", "test%20project/100%25.json")
        self.assert_normalized_uri("../AGENTS.md", "AGENTS.md")

    def test_absolute_file_uri_and_home_path(self):
        path = self.project / ".claude" / "settings.json"
        for uri in (
            str(path),
            path.as_uri(),
            path.as_uri().replace("file://", "file://localhost"),
            "~/repo/test%20project/.claude/settings.json",
            "%7E%2Frepo/test%20project/.claude/settings.json",
        ):
            with self.subTest(uri=uri):
                self.assert_normalized_uri(uri, "test%20project/.claude/settings.json")

    def test_external_uris_are_redacted_for_upload(self):
        outside = self.home / "outside"
        outside.mkdir()
        (self.project / "external").symlink_to(outside, target_is_directory=True)
        for uri in (
            (outside / "AGENTS.md").as_uri(),
            str(outside / "AGENTS.md"),
            "~%2Foutside/AGENTS.md",
            "%2e%2e/%2e%2e/outside/AGENTS.md",
            "external/AGENTS.md",
            "file://remote.invalid/AGENTS.md",
        ):
            with self.subTest(uri=uri):
                self.assert_normalized_uri(uri, REDACTED)
                self.assertNotIn(str(self.home), self.output.read_text(encoding="utf-8"))

    def test_local_home_uri_is_anonymized(self):
        self.assert_normalized_uri(
            str(self.home / ".claude/settings.json"), "~/.claude/settings.json", strict=False,
        )

    def test_malformed_uris_are_redacted_without_losing_other_results(self):
        uris = ("%FF", "file:///tmp/%FF", "dir\\name", "dir%5Cname", "name%00", "AGENTS.md")
        doc = sarif_document()
        run = doc["runs"][0]
        run["results"] = [sarif_document(uri)["runs"][0]["results"][0] for uri in uris]
        self.source.write_text(json.dumps(doc), encoding="utf-8")
        outcome = self.normalize()
        self.assertEqual(outcome.returncode, 0, outcome.stderr)
        results = json.loads(self.output.read_text(encoding="utf-8"))["runs"][0]["results"]
        actual = [result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                  for result in results]
        self.assertEqual(actual, [REDACTED] * 5 + ["test%20project/AGENTS.md"])

    def test_invocation_tool_and_external_reference_paths_are_cleaned(self):
        doc = sarif_document()
        run = doc["runs"][0]
        invocation = run["invocations"][0]
        audit_properties = invocation["properties"].copy()
        local_path = str(self.root / "local")
        repo_path = str(self.project / "input.txt")
        invocation.update({
            "workingDirectory": artifact_location(str(self.project)),
            "executableLocation": artifact_location(local_path),
            "stdin": artifact_location(repo_path),
            "stdout": artifact_location(local_path),
            "stderr": artifact_location(local_path),
            "stdoutStderr": artifact_location(local_path),
            "responseFiles": [artifact_location(repo_path), artifact_location(local_path)],
            "commandLine": f"tool --project {self.home}",
            "arguments": [local_path],
            "account": self.home.name,
            "machine": "synthetic-runner",
            "environmentVariables": {"HOME": str(self.home)},
        })
        run["tool"]["driver"]["locations"] = [artifact_location(local_path)]
        run["tool"]["extensions"] = [{"name": "extension", "locations": [artifact_location(repo_path)]}]
        run["externalPropertyFileReferences"] = {
            "driver": {"location": artifact_location(local_path)},
            "extensions": [{"location": artifact_location(repo_path)}],
        }
        self.source.write_text(json.dumps(doc), encoding="utf-8")
        result = self.normalize()
        self.assertEqual(result.returncode, 0, result.stderr)
        serialized = self.output.read_text(encoding="utf-8")
        for value in (str(self.root), str(self.home), self.home.name, "synthetic-runner"):
            self.assertNotIn(value, serialized)
        normalized = json.loads(serialized)["runs"][0]
        cleaned = normalized["invocations"][0]
        for key in ("commandLine", "arguments", "account", "machine", "environmentVariables"):
            self.assertNotIn(key, cleaned)
        for key in ("executableLocation", "stdout", "stderr", "stdoutStderr"):
            self.assertEqual(cleaned[key], artifact_location(REDACTED))
        relative_file = artifact_location("test%20project/input.txt")
        self.assertEqual(cleaned["stdin"], relative_file)
        self.assertEqual(cleaned["workingDirectory"], artifact_location("test%20project"))
        self.assertEqual(cleaned["responseFiles"], [relative_file, artifact_location(REDACTED)])
        self.assertEqual(cleaned["properties"], audit_properties)
        self.assertEqual(normalized["tool"]["driver"]["locations"], [artifact_location(REDACTED)])
        self.assertEqual(normalized["tool"]["extensions"][0]["locations"], [relative_file])
        refs = normalized["externalPropertyFileReferences"]
        self.assertEqual(refs["driver"]["location"], artifact_location(REDACTED))
        self.assertEqual(refs["extensions"][0]["location"], relative_file)

    def test_unknown_uri_base_is_redacted_and_base_map_removed(self):
        doc = sarif_document()
        run = doc["runs"][0]
        run["originalUriBaseIds"] = {"ROOT": artifact_location(self.home.as_uri())}
        holder = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
        holder["uriBaseId"] = "ROOT"
        self.source.write_text(json.dumps(doc), encoding="utf-8")
        result = self.normalize()
        self.assertEqual(result.returncode, 0, result.stderr)
        normalized = json.loads(self.output.read_text(encoding="utf-8"))["runs"][0]
        self.assertNotIn("originalUriBaseIds", normalized)
        self.assertEqual(normalized["results"][0]["locations"], [physical_location(REDACTED)])

    def test_invalid_input_preserves_destination(self):
        for raw in ("", "{", "null", '{"version":"2.0","runs":[]}',
                    '{"version":"2.1.0","runs":{}}', '{"version":"2.1.0","runs":[0]}',
                    '{"version":"2.1.0","runs":[{}]}', '{"version":"2.1.0","runs":[]}',
                    '{"version":"2.1.0","runs":[],"x":NaN}'):
            with self.subTest(raw=raw):
                self.source.write_text(raw, encoding="utf-8")
                self.output.write_text("existing", encoding="utf-8")
                result = self.normalize()
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(self.output.read_text(encoding="utf-8"), "existing")

    def test_malformed_locations_are_rejected(self):
        doc = sarif_document()
        doc["runs"][0]["results"][0]["locations"] = {"invalid": "not an array"}
        self.source.write_text(json.dumps(doc), encoding="utf-8")
        result = self.normalize()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertFalse(self.output.exists())

    def test_upload_requires_a_primary_artifact_uri_for_locations(self):
        for locations in ([], [{}], [{"physicalLocation": {}}], [physical_location("")],
                          [{}, physical_location("AGENTS.md")]):
            with self.subTest(locations=locations):
                doc = sarif_document()
                doc["runs"][0]["results"][0]["locations"] = locations
                self.source.write_text(json.dumps(doc), encoding="utf-8")
                result = self.normalize()
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.output.exists())
                local = self.normalize(strict=False)
                self.assertEqual(local.returncode, 0, local.stderr)
                self.output.unlink()

    def test_missing_output_directory_has_a_specific_error(self):
        self.source.write_text(json.dumps(sarif_document()), encoding="utf-8")
        self.output = self.root / "missing" / "final.sarif"
        result = self.normalize()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertFalse(self.output.parent.exists())

    def test_atomic_replace_does_not_follow_destination_symlink(self):
        target = self.root / "original"
        target.write_text("existing", encoding="utf-8")
        self.output.symlink_to(target)
        self.assert_normalized_uri("AGENTS.md", "test%20project/AGENTS.md")
        self.assertFalse(self.output.is_symlink())
        self.assertEqual(target.read_text(encoding="utf-8"), "existing")


class RunActionTests(ScriptTest):
    def setUp(self):
        super().setUp()
        self.log = self.root / "argv.jsonl"
        self.github_output = self.root / "github-output"
        subprocess.run(["git", "init", "-q", "--object-format=sha1", self.workspace], check=True)
        tree = subprocess.check_output(["git", "write-tree"], cwd=self.workspace, text=True).strip()
        identity = {
            "NAME": "Fixture Author", "EMAIL": "fixture@example.invalid", "DATE": "2026-01-01T00:00:00Z",
        }
        commit_env = {
            **os.environ,
            **{f"GIT_{role}_{key}": value for role in ("AUTHOR", "COMMITTER") for key, value in identity.items()},
        }
        self.sha = subprocess.check_output(
            ["git", "commit-tree", "--no-gpg-sign", tree, "-m", "Fixture checkout"],
            cwd=self.workspace, env=commit_env, text=True,
        ).strip()
        subprocess.run(["git", "update-ref", "HEAD", self.sha], cwd=self.workspace, check=True)
        self.audit = self.root / "verification.json"
        self.audit.write_text(json.dumps({"repo_commit": self.sha}), encoding="utf-8")
        self.env = {
            **{key: value for key, value in os.environ.items() if not key.startswith("INPUT_")},
            "PATH": f"{self.root}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(self.home),
            "RUNNER_OS": "Linux",
            "RUNNER_TEMP": str(self.root),
            "GITHUB_WORKSPACE": str(self.workspace),
            "GITHUB_OUTPUT": str(self.github_output),
            "INPUT_PATH": self.project.name,
            "INPUT_SARIF_FILE": str(self.output),
            "INPUT_UPLOAD_SARIF": "false",
            "STUB_ARGV": str(self.log),
            "STUB_VERSION": "vettalon 0.12.0",
        }
        binary = self.root / "vettalon"
        binary.write_text(f"""#!{sys.executable}
import json
import os
from pathlib import Path
import sys

args = sys.argv[1:]
with open(os.environ["STUB_ARGV"], "a", encoding="utf-8") as log:
    log.write(json.dumps(args) + "\\n")
if args == ["--version"]:
    print(os.environ["STUB_VERSION"])
    sys.exit(int(os.environ.get("STUB_VERSION_EXIT", "0")))
elif args[-1] == "--help":
    print(os.environ.get("STUB_HELP", "usage"))
    sys.exit(int(os.environ.get("STUB_HELP_EXIT", "0")))
else:
    flag = "--sarif" if args[0] == "scan" else "--out"
    report = Path(args[args.index(flag) + 1])
    assert report.parent.stat().st_mode & 0o777 == 0o700
    assert not report.exists() and not report.is_symlink()
    if "STUB_SARIF" in os.environ:
        if os.environ["STUB_SARIF"] == "symlink":
            report.symlink_to(os.environ["GITHUB_OUTPUT"])
        else:
            report.write_text(os.environ["STUB_SARIF"], encoding="utf-8")
    if args[0] == "scan" and "STUB_AUDIT" in os.environ:
        path = Path(args[args.index("--report") + 1])
        path.write_text(os.environ["STUB_AUDIT"], encoding="utf-8")
    print(os.environ.get("STUB_DIAGNOSTICS", ""), file=sys.stderr)
    sys.exit(int(os.environ.get("STUB_EXIT", "0")))
""", encoding="utf-8")
        binary.chmod(0o700)

    def run_action(self, *args, **env):
        self.github_output.unlink(missing_ok=True)
        self.log.unlink(missing_ok=True)
        return subprocess.run(
            [which("bash"), str(SCRIPTS / "run-action.sh"), *args],
            env={**self.env, **env}, cwd=self.workspace, capture_output=True, text=True,
        )

    def get_outputs(self):
        return dict(line.split("=", 1) for line in self.github_output.read_text().splitlines())

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def stub_document(self, mode, *, findings=False, incomplete=False, verdict="pass"):
        doc = sarif_document()
        run = doc["runs"][0]
        driver = run["tool"]["driver"]
        driver["name"] = {
            "scan": "vettalon", "toolchain": "vettalon-toolchain",
            "deps-check": "vettalon deps-check", "verification-gate": "vettalon",
        }[mode]
        if findings:
            run["results"][0]["properties"]["severity"] = "high"
            driver["rules"] = [{"id": "ST005", "properties": {"tags": ["security"]}}]
        else:
            run["results"] = []
        if mode in ("toolchain", "deps-check"):
            run["invocations"][0]["properties"].update(
                complete=not incomplete, incomplete_reasons=["unreadable"] if incomplete else [],
            )
            if mode == "deps-check":
                run["invocations"][0]["properties"].update(online=False, rules_version="dc-rules-1")
        else:
            del run["invocations"]
            run["properties"] = {"vettalon.run_status": "incomplete" if incomplete else "complete"}
            if findings:
                run["results"][0].update(
                    level="error", partialFingerprints={"vettalonRootCause/v1": "fixture-fingerprint"},
                )
                run["results"][0]["properties"].update({
                    "vettalon.status": "confirmed", "vettalon.engine": "semgrep", "vettalon.severity": "high",
                })
                for field in ("locations", "relatedLocations"):
                    run["results"][0][field][0]["physicalLocation"]["artifactLocation"]["uriBaseId"] = "SRCROOT"
        if mode == "verification-gate":
            if findings:
                run["results"][0]["properties"]["vettalon"] = {
                    "verified_backed": True,
                    "maintainer_confirmed": True,
                    "trust_tier": "differential_verified",
                }
            run["properties"]["vettalon"] = {"verification_gate": {
                "total_active_findings": int(findings),
                "verified_backed_count": int(findings),
                "unverified_denominator": 0,
                "maintainer_confirmed_count": int(findings),
                "maintainer_confirmed_is_overlapping": True,
                "rejected_receipt_count": 0,
                "rejected_receipts": [],
                "gate_verdict": verdict,
                "incomplete_reasons": ["report:units_failed"] if incomplete else [],
            }}
        return doc

    def scan_audit(self, doc):
        run = doc["runs"][0]
        findings = [{
            "rule_id": item["ruleId"],
            "root_fingerprint": item["partialFingerprints"]["vettalonRootCause/v1"],
            "severity": item["properties"]["vettalon.severity"],
            "status": item["properties"]["vettalon.status"],
            "source_engine": item["properties"]["vettalon.engine"],
        } for item in run.get("results", [])]
        return {
            "run_status": run.get("properties", {}).get("vettalon.run_status"),
            "findings": findings,
            "summary": {"total_findings": len(findings), "by_severity": {
                "low": 0, "medium": 0, "high": len(findings), "critical": 0, "info": 0,
            }},
        }

    def action_default(self, name):
        definition = (ROOT / "action.yml").read_text(encoding="utf-8")
        return re.search(rf"(?m)^  {name}:\n(?:    [^\n]*\n)*?    default: '([^']*)'", definition)[1]

    def assert_conflict(self, outputs, raw):
        self.assertEqual(outputs["exit-code"], "2")
        self.assertEqual(outputs["exit-reason"], "result-conflict")
        self.assertEqual(outputs["raw-exit-code"], str(raw))
        self.assertEqual(outputs["sarif-file"], "")
        self.assertNotIn("upload-file", outputs)

    def run_mode(self, mode, doc, code=0, **env):
        options = {"INPUT_MODE": mode, "STUB_EXIT": str(code)}
        if doc is not None:
            options["STUB_SARIF"] = json.dumps(doc) if not isinstance(doc, str) else doc
        if mode == "verification-gate":
            options["INPUT_VERIFICATION_REPORT"] = str(self.audit)
        if mode == "scan" and isinstance(doc, dict) and doc.get("runs") and "STUB_AUDIT" not in env:
            options["STUB_AUDIT"] = json.dumps(self.scan_audit(doc))
        result = self.run_action(**{**options, **env})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(list(self.root.glob("vettalon-run-*")))
        return self.get_outputs()

    def test_mode_arguments_and_default_threshold(self):
        for mode, command in (
            ("scan", ["scan"]), ("toolchain", ["toolchain", "audit"]),
            ("deps-check", ["deps-check"]), ("verification-gate", ["verification", "gate"]),
        ):
            with self.subTest(mode=mode):
                outputs = self.run_mode(mode, self.stub_document(mode))
                self.assertEqual(outputs["exit-code"], "0")
                self.assertEqual(outputs["raw-exit-code"], "0")
                self.assertEqual(outputs["tested-sha"], self.sha)
                self.assertEqual(outputs["exit-reason"], "passed")
                args = self.calls()[-1]
                self.assertEqual(args[:len(command)], command)
                if mode in ("scan", "deps-check"):
                    self.assertEqual(args[-2:], ["--", str(self.project)])
                if mode == "toolchain":
                    self.assertEqual(args[args.index("--project") + 1], str(self.project))
                    self.assertEqual(args[args.index("--scope") + 1], "project")
                if mode == "verification-gate":
                    self.assertIn("--min-evidence", args)
                    self.assertNotIn("--allow-incomplete", args)
                    self.assertNotIn("--allow-maintainer-confirmed", args)
                    self.assertNotIn("--require-signed", args)
                else:
                    self.assertEqual(args[args.index("--fail-on") + 1], "high")
                self.assertNotIn("--online", args)
                self.assertEqual(json.loads(outputs["effective-policy-summary"]), {
                    "mode": mode, "cli_version": "0.12.0", "threshold": "high",
                    "policy_source": "default", "policy_digest": None,
                    "ast_slice_mode": "off",
                })
                self.assertEqual(outputs["ast-slice-mode"], "off")
                self.assertEqual(outputs["ast-slice-diagnostics-file"], "")
                self.assertNotIn("--ast-slice", args)
                self.assertNotIn("--ast-slice-strict", args)

    def test_repeated_receipts_key_and_opt_in_arguments(self):
        key = self.root / "example public.pem"
        key.touch()
        (self.workspace / "receipts").mkdir()
        (self.workspace / "receipts/one").touch()
        (self.workspace / "receipts with space").mkdir()
        outputs = self.run_mode(
            "verification-gate", self.stub_document("verification-gate"),
            INPUT_VERIFICATION_RECEIPTS=" receipts/one\n\nreceipts with space\r\n",
            INPUT_VERIFICATION_PUBLIC_KEY=str(key), INPUT_VERIFICATION_MIN_SEVERITY="critical",
            INPUT_VERIFICATION_MIN_EVIDENCE="confirmed", INPUT_VERIFICATION_ALLOW_MAINTAINER_CONFIRMED="true",
        )
        self.assertEqual(outputs["exit-code"], "0")
        args = self.calls()[-1]
        receipts = [args[i + 1] for i, arg in enumerate(args) if arg == "--receipts"]
        self.assertEqual(receipts, [str(self.workspace / name) for name in ("receipts/one", "receipts with space")])
        self.assertIn("--allow-maintainer-confirmed", args)
        self.assertEqual(args[args.index("--require-signed"):][:3], ["--require-signed", "--pubkey", str(key)])
        self.assertEqual(args[args.index("--min-severity") + 1], "critical")
        self.assertEqual(args[args.index("--min-evidence") + 1], "confirmed")

    @unittest.skipUnless(sys.version_info >= (3, 11), "requires tomllib")
    def test_policy_omission_preserves_file_threshold_and_explicit_override(self):
        policy = self.workspace / "vettalon.policy.toml"
        policy.write_text('version = 1\nfail_on = "low"\n', encoding="utf-8")
        for mode in ("deps-check", "toolchain", "scan"):
            for explicit in (self.action_default("fail-on"), "", "critical"):
                with self.subTest(mode=mode, explicit=explicit):
                    outputs = self.run_mode(
                        mode, self.stub_document(mode), INPUT_POLICY=policy.name,
                        INPUT_FAIL_ON=explicit, STUB_HELP="    --policy <PATH>",
                    )
                    self.assertEqual(outputs["exit-code"], "0")
                    args = self.calls()[-1]
                    self.assertEqual(args[args.index("--policy") + 1], str(policy))
                    if explicit == "critical":
                        self.assertEqual(args[args.index("--fail-on") + 1], explicit)
                    else:
                        self.assertNotIn("--fail-on", args)
                    summary = json.loads(outputs["effective-policy-summary"])
                    self.assertEqual(summary["threshold"], "critical" if explicit == "critical" else "low")
                    self.assertEqual(summary["policy_source"], "input+repository" if explicit == "critical" else "repository")
                    self.assertRegex(summary["policy_digest"], r"^[a-f0-9]{64}$")
                    self.assertNotIn(str(self.workspace), outputs["effective-policy-summary"])

    def test_bad_policy_path_syntax_and_unsupported_cli(self):
        outside = self.root / "vettalon.policy.toml"
        outside.write_text("version = 1\n", encoding="utf-8")
        link = self.workspace / "vettalon.policy.toml"
        link.symlink_to(outside)
        for value in ("../vettalon.policy.toml", link.name, "missing/vettalon.policy.toml"):
            with self.subTest(value=value):
                self.assertEqual(self.run_action("--preflight", INPUT_POLICY=value).returncode, 2)
                outputs = self.get_outputs()
                self.assertEqual(outputs["exit-reason"], "policy-invalid")
                self.assertEqual(outputs["raw-exit-code"], "")
                self.assertEqual(self.calls(), [])
        link.unlink()
        for text in ("", "[", "version = true", "version = 2"):
            link.write_text(text, encoding="utf-8")
            self.assertEqual(self.run_action("--preflight", INPUT_POLICY=link.name).returncode, 2)
            self.assertEqual(self.get_outputs()["exit-reason"], "policy-invalid")
        link.write_text("schema_version = 1\n", encoding="utf-8")
        parent_segment = f"{self.project.name}/../{link.name}"
        rejected = self.run_action("--preflight", INPUT_POLICY=parent_segment)
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("parent directory components", rejected.stderr)
        if sys.version_info >= (3, 11):
            outputs = self.run_mode("deps-check", self.stub_document("deps-check"), INPUT_POLICY=link.name)
            self.assertEqual(outputs["exit-reason"], "cli-unsupported")
            self.assertEqual(outputs["raw-exit-code"], "")
            self.assertEqual(self.calls(), [["--version"], ["deps-check", "--help"]])

    def test_org_policy_fails_closed(self):
        policy = self.workspace / "org.toml"
        policy.write_text("version = 1", encoding="utf-8")
        key = self.workspace / "org.pem"
        key.write_text("invalid", encoding="utf-8")
        self.assertEqual(self.run_action("--preflight", INPUT_ORG_POLICY=policy.name).returncode, 2)
        self.assertEqual(self.get_outputs()["exit-reason"], "org-policy-unavailable")
        if which("openssl"):
            self.assertEqual(self.run_action("--preflight", INPUT_ORG_POLICY=policy.name,
                                             INPUT_ORG_POLICY_PUBKEY=key.name).returncode, 2)
            self.assertEqual(self.get_outputs()["exit-reason"], "org-policy-invalid")
            private = self.root / "fixture-private.pem"
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", private], check=True)
            subprocess.run(["openssl", "pkey", "-in", private, "-pubout", "-out", key], check=True)
            self.assertEqual(self.run_action("--preflight", INPUT_ORG_POLICY=policy.name,
                                             INPUT_ORG_POLICY_PUBKEY=key.name).returncode, 2)
            self.assertEqual(self.get_outputs()["exit-reason"], "org-policy-unavailable")
        self.assertEqual(self.calls(), [])

    def test_preflight_rejects_misconfigured_modes_and_windows(self):
        cases = (
            {"INPUT_MODE": "unknown"},
            {"INPUT_MODE": "toolchain", "INPUT_TOOLCHAIN_SCOPE": "all", "INPUT_UPLOAD_SARIF": "true"},
            {"INPUT_MODE": "deps-check", "INPUT_FAIL_ON": "info"},
            {"INPUT_MODE": "deps-check", "INPUT_UPLOAD_SARIF": "yes"},
            {"INPUT_MODE": "verification-gate", "INPUT_VERIFICATION_MIN_EVIDENCE": "confirmed"},
        )
        for options in cases:
            with self.subTest(options=options):
                self.assertEqual(self.run_action("--preflight", **options).returncode, 2)
                self.assertEqual(self.get_outputs()["exit-reason"], "policy-invalid")
        self.assertEqual(self.run_action("--preflight", RUNNER_OS="Windows").returncode, 2)
        self.assertEqual(self.get_outputs(), {
            "tested-sha": self.sha, "raw-exit-code": "", "sarif-file": "",
            "exit-code": "2", "exit-reason": "unsupported-os",
        })
        self.assertEqual(self.calls(), [])

    def test_threshold_blocks_for_all_modes(self):
        for mode in ("scan", "toolchain", "deps-check", "verification-gate"):
            with self.subTest(mode=mode):
                doc = self.stub_document(mode, findings=True, verdict="block")
                outputs = self.run_mode(mode, doc, 1)
                self.assertEqual(outputs["exit-code"], "1")
                self.assertEqual(outputs["exit-reason"], "threshold-blocked")
                self.assertEqual(outputs["raw-exit-code"], "1")
                self.assertEqual(outputs["sarif-file"], str(self.output))

    def test_scan_gate_result_is_checked_independently_of_verification_metadata(self):
        doc = self.stub_document("scan", findings=True)
        audit = self.scan_audit(doc)
        audit["summary"]["policy"] = [{"failed": True}]
        values = {"INPUT_GATES": " # Comment\n severity>=high count>0 \n", "INPUT_FAIL_ON": "",
                  "STUB_AUDIT": json.dumps(audit)}
        outputs = self.run_mode("scan", doc, 1, **values)
        self.assertEqual(outputs["exit-reason"], "threshold-blocked")
        args = self.calls()[-1]
        self.assertIn("--gate=severity>=high count>0", args)
        self.assertNotIn("--gate", args)
        self.assertNotIn("--fail-on", args)
        self.assertEqual(json.loads(outputs["effective-policy-summary"])["threshold"], "none")
        self.assertEqual(self.run_mode("scan", doc, 0, **values)["exit-reason"], "result-conflict")

    def test_incomplete_and_noncontract_exits(self):
        for mode, raw in (("scan", 4), ("toolchain", 2), ("deps-check", 0), ("deps-check", 2),
                          ("verification-gate", 2)):
            with self.subTest(mode=mode, raw=raw):
                doc = self.stub_document(mode, incomplete=True, verdict="incomplete")
                if mode == "verification-gate":
                    self.audit.write_text(json.dumps({"run_status": "incomplete"}), encoding="utf-8")
                if mode == "deps-check" and raw == 2:
                    doc["runs"][0]["invocations"][0]["executionSuccessful"] = False
                outputs = self.run_mode(mode, doc, raw, INPUT_UPLOAD_SARIF="true")
                self.assertEqual(outputs["exit-code"], "2")
                self.assertEqual(outputs["exit-reason"], "result-conflict")
                self.assertEqual(outputs["raw-exit-code"], str(raw))
                self.assertEqual(outputs["sarif-file"], str(self.output))
                self.assertNotIn("upload-file", outputs)
                self.assertFalse(list(self.root.glob("vettalon-upload-*")))
                result = self.run_action("--finish", RUN_CODE="2", RUN_REASON="result-conflict",
                                         UPLOAD_OUTCOME="skipped")
                self.assertEqual(result.returncode, 2)
                self.assertEqual(self.get_outputs()["exit-reason"], "result-conflict")
        outputs = self.run_mode("toolchain", self.stub_document("toolchain", incomplete=True),
                                INPUT_ALLOW_INCOMPLETE="true")
        self.assertEqual(outputs["exit-code"], "0")
        self.assertIn("--allow-incomplete", self.calls()[-1])
        outputs = self.run_mode("deps-check", self.stub_document("deps-check"), 127)
        self.assertEqual(outputs["exit-reason"], "result-conflict")
        self.assertEqual(outputs["raw-exit-code"], "127")
        self.assertEqual(outputs["sarif-file"], "")

    def test_incomplete_toolchain_opt_in_is_local_only(self):
        for upload in (False, True):
            for raw in (0, 1):
                with self.subTest(upload=upload, raw=raw):
                    doc = self.stub_document("toolchain", findings=raw == 1, incomplete=True)
                    options = {
                        "INPUT_TOOLCHAIN_SCOPE": "project",
                        "INPUT_ALLOW_INCOMPLETE": "true",
                        "INPUT_UPLOAD_SARIF": str(upload).lower(),
                    }
                    self.output.unlink(missing_ok=True)
                    self.assert_conflict(self.run_mode("toolchain", doc, 1 - raw, **options), 1 - raw)
                    self.assertFalse(self.output.exists())

                    outputs = self.run_mode("toolchain", doc, raw, **options)
                    expected = 2 if upload else raw
                    reason = ("passed", "threshold-blocked", "result-conflict")[expected]
                    self.assertEqual(outputs["exit-code"], str(expected))
                    self.assertEqual(outputs["exit-reason"], reason)
                    self.assertEqual(outputs["raw-exit-code"], str(raw))
                    self.assertEqual(outputs["sarif-file"], str(self.output))
                    published = json.loads(self.output.read_text(encoding="utf-8"))
                    self.assertFalse(published["runs"][0]["invocations"][0]["properties"]["complete"])
                    self.assertIn("--allow-incomplete", self.calls()[-1])
                    self.assertNotIn("upload-file", outputs)
                    self.assertFalse(list(self.root.glob("vettalon-upload-*")))

                    result = self.run_action("--finish", RUN_CODE=outputs["exit-code"], RUN_REASON=reason,
                                             UPLOAD_OUTCOME="skipped", UPLOAD_FILE=outputs.get("upload-file", ""))
                    self.assertEqual(result.returncode, expected)
                    self.assertEqual(self.get_outputs()["exit-reason"], reason)

    def test_missing_invalid_and_stale_reports(self):
        self.output.write_text("old report", encoding="utf-8")
        for mode in ("scan", "toolchain", "deps-check", "verification-gate"):
            for doc in (None, "", "{", "symlink", {"version": "2.1.0", "runs": []}):
                with self.subTest(mode=mode, doc=doc):
                    outputs = self.run_mode(mode, doc)
                    self.assertEqual(outputs["exit-code"], "2")
                    self.assertEqual(outputs["raw-exit-code"], "0")
                    self.assertEqual(outputs["exit-reason"], "report-missing" if doc is None else "report-invalid")
                    self.assertEqual(outputs["sarif-file"], "")
                    self.assertNotIn("upload-file", outputs)
                    self.assertEqual(self.output.read_text(encoding="utf-8"), "old report")

    def test_result_conflicts_and_incomplete_metadata(self):
        cases = [
            ("scan", self.stub_document("scan", findings=True), 0),
            ("deps-check", self.stub_document("deps-check"), 1),
            ("toolchain", self.stub_document("toolchain"), 2),
            ("verification-gate", self.stub_document("verification-gate", findings=True, verdict="block"), 0),
        ]
        for mode, doc, raw in cases:
            with self.subTest(mode=mode):
                outputs = self.run_mode(mode, doc, raw)
                self.assertEqual(outputs["exit-reason"], "result-conflict")
                self.assertEqual(outputs["sarif-file"], "")
        doc = self.stub_document("deps-check")
        del doc["runs"][0]["invocations"][0]["properties"]["complete"]
        outputs = self.run_mode("deps-check", doc)
        self.assertEqual(outputs["exit-reason"], "report-invalid")

    def test_verification_denominator_sha_and_privacy_projection(self):
        doc = self.stub_document("verification-gate", findings=True, verdict="block")
        run = doc["runs"][0]
        gate = run["properties"]["vettalon"]["verification_gate"]
        gate["unverified_denominator"] = 1
        self.assertEqual(self.run_mode("verification-gate", doc, 1)["exit-reason"], "result-conflict")
        gate["unverified_denominator"] = 0
        self.audit.write_text(json.dumps({"repo_commit": "f" * 40}), encoding="utf-8")
        outputs = self.run_mode("verification-gate", doc, 1)
        self.assertEqual(outputs["exit-reason"], "result-conflict")
        self.assertEqual(outputs["raw-exit-code"], "1")
        self.assertEqual(outputs["tested-sha"], self.sha)
        self.assertFalse(self.output.exists())
        self.audit.write_text(json.dumps({"repo_commit": self.sha}), encoding="utf-8")

        private_path = str(self.home / "receipt.json")
        run["invocations"] = [{"executionSuccessful": True, "environmentVariables": {"HOME": str(self.home)}}]
        gate["rejected_receipt_count"] = 1
        gate["rejected_receipts"] = [{"receipt_path": private_path}]
        run["results"][0]["properties"]["vettalon"]["receipt_rejections"] = gate["rejected_receipts"]
        outputs = self.run_mode("verification-gate", doc, 1, INPUT_UPLOAD_SARIF="true")
        self.assertEqual(outputs["exit-code"], "1")
        for key, value in {
            "total-active": "1", "verified-backed": "1", "unverified-denominator": "0",
            "maintainer-confirmed": "1", "rejected-receipts": "1",
        }.items():
            self.assertEqual(outputs["verification-" + key], value)
        projected_text = Path(outputs["upload-file"]).read_text(encoding="utf-8")
        self.assertNotIn(private_path, projected_text)
        self.assertNotIn("environmentVariables", projected_text)
        local_text = self.output.read_text(encoding="utf-8")
        self.assertIn(private_path, local_text)
        self.assertIn("environmentVariables", local_text)
        projected = json.loads(projected_text)["runs"][0]
        self.assertEqual(projected["tool"]["driver"]["rules"][0]["id"], "ST005")
        self.assertEqual(projected["results"][0]["locations"][0], physical_location("test%20project/AGENTS.md"))
        projected_gate = projected["properties"]["vettalon"]["verification_gate"]
        self.assertEqual(projected_gate["rejected_receipt_count"], 1)
        self.assertEqual(projected_gate["unverified_denominator"], 0)

    def test_scan_rebases_emitter_source_root_and_redacts_declared_replacement(self):
        doc = self.stub_document("scan", findings=True)
        outputs = self.run_mode("scan", doc, 1, INPUT_UPLOAD_SARIF="true")
        for path in (self.output, Path(outputs["upload-file"])):
            run = json.loads(path.read_text())["runs"][0]
            self.assertEqual(run["results"][0]["locations"], [physical_location("test%20project/AGENTS.md")])
        doc["runs"][0]["originalUriBaseIds"] = {"SRCROOT": artifact_location(self.home.as_uri())}
        outputs = self.run_mode("scan", doc, 1, INPUT_UPLOAD_SARIF="true")
        for path in (self.output, Path(outputs["upload-file"])):
            run = json.loads(path.read_text())["runs"][0]
            self.assertEqual(run["results"][0]["locations"], [physical_location(REDACTED)])
            self.assertNotIn("originalUriBaseIds", run)

    def test_finish_propagates_block_only_after_upload_and_maps_failure(self):
        for upload, effective, reason in (
            ("success", 1, "threshold-blocked"), ("failure", 2, "upload-failed"),
            ("skipped", 2, "upload-failed"),
        ):
            with self.subTest(upload=upload):
                outputs = self.run_mode("deps-check", self.stub_document("deps-check", findings=True), 1,
                                        INPUT_UPLOAD_SARIF="true")
                upload_path = Path(outputs["upload-file"])
                self.assertTrue(upload_path.is_file())
                result = self.run_action("--finish", RUN_CODE=outputs["exit-code"],
                                         RUN_REASON=outputs["exit-reason"],
                                         UPLOAD_OUTCOME=upload, UPLOAD_FILE=str(upload_path))
                self.assertEqual(result.returncode, effective)
                self.assertEqual(self.get_outputs()["exit-reason"], reason)
                self.assertFalse(upload_path.parent.exists())
        result = self.run_action("--finish", INSTALL_OUTCOME="failure")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.get_outputs()["exit-reason"], "install-failed")

    def test_verification_completeness_signals_and_legacy_audits(self):
        cases = (
            ({"schema_version": 1, "incomplete": True}, None, "pass", 0, "conflict"),
            ({"schema_version": 1, "incomplete": True}, None, "incomplete", 2, "local"),
            ({"schema_version": 1}, None, "pass", 0, "pass"),
            ({"run_status": "incomplete"}, "complete", "pass", 0, "conflict"),
            ({"run_status": "complete"}, "incomplete", "pass", 0, "conflict"),
            ({"run_status": "incomplete"}, "incomplete", "pass", 0, "conflict"),
            ({"run_status": "incomplete"}, "incomplete", "incomplete", 0, "conflict"),
            ({"run_status": "incomplete"}, "incomplete", "incomplete", 2, "local"),
            ({"run_status": "complete", "incomplete": True}, "complete", "pass", 0, "conflict"),
            ({"run_status": "complete"}, "complete", "incomplete", 2, "conflict"),
            ({"run_status": "complete"}, "complete", "incomplete", 2, "receipt-only"),
        )
        for audit, state, gate_verdict, raw, expect in cases:
            with self.subTest(audit=audit, state=state, gate=gate_verdict, raw=raw, expect=expect):
                self.audit.write_text(json.dumps(audit), encoding="utf-8")
                self.output.unlink(missing_ok=True)
                incomplete = gate_verdict == "incomplete"
                doc = self.stub_document("verification-gate", incomplete=incomplete, verdict=gate_verdict)
                props = doc["runs"][0]["properties"]
                props.pop("vettalon.run_status")
                if state is not None:
                    props["vettalon.run_status"] = state
                if expect == "receipt-only":
                    props["vettalon"]["verification_gate"]["incomplete_reasons"] = ["receipt:partial.json"]
                result = self.run_mode("verification-gate", doc, raw)
                if expect == "conflict":
                    self.assert_conflict(result, raw)
                    self.assertFalse(self.output.exists())
                else:
                    self.assertEqual(result["sarif-file"], str(self.output))
                    self.assertEqual(result["exit-code"], str(raw))

    def test_scan_rejects_undercount_wrong_severity_and_sarif_contradiction(self):
        for cause in ("undercount", "wrong bucket", "SARIF mismatch"):
            with self.subTest(cause=cause):
                doc = self.stub_document("scan", findings=True)
                audit = self.scan_audit(doc)
                if cause != "SARIF mismatch":
                    counts = audit["summary"]["by_severity"]
                    counts["high"] = 0
                    if cause == "wrong bucket":
                        counts["low"] = 1
                else:
                    doc["runs"][0]["results"][0]["properties"]["vettalon.severity"] = "critical"
                outputs = self.run_mode("scan", doc, STUB_AUDIT=json.dumps(audit), INPUT_UPLOAD_SARIF="true")
                self.assert_conflict(outputs, 0)
                self.assertFalse(self.output.exists())

    def test_scan_eligible_statuses_scope_and_null_policy(self):
        for status, outside_scope, include, expected in (
            ("needs_human", False, False, 0),
            ("needs_human", False, True, 1),
            ("suppressed", False, False, 0),
            ("refuted", False, False, 0),
            ("candidate", True, False, 0),
        ):
            with self.subTest(status=status, outside_scope=outside_scope, include=include):
                doc = self.stub_document("scan", findings=True)
                doc["runs"][0]["results"][0]["properties"]["vettalon.status"] = status
                audit = self.scan_audit(doc)
                summary = audit["summary"]
                summary["policy"] = None
                summary["by_severity"]["high"] = expected
                summary["gate_includes_needs_human"] = include
                summary["needs_human_by_severity"] = {
                    **summary["by_severity"], "high": int(status == "needs_human" and not include),
                }
                if outside_scope:
                    audit["findings"][0]["evidence"] = [
                        {"kind": "scope_note", "source": "diff_scope", "detail": "outside_diff_scope"},
                    ]
                outputs = self.run_mode("scan", doc, expected, STUB_AUDIT=json.dumps(audit))
                self.assertEqual(outputs["exit-code"], str(expected))
        for legacy in (False, True):
            doc = self.stub_document("scan", findings=legacy)
            audit = self.scan_audit(doc)
            audit["summary"]["policy"] = None
            if legacy:
                del doc["runs"][0]["results"][0]["properties"]["vettalon.severity"]
            outputs = self.run_mode(
                "scan", doc, int(legacy), STUB_AUDIT=json.dumps(audit),
                STUB_VERSION="vettalon 0.2.0" if legacy else "vettalon 0.12.0",
            )
            self.assertEqual(outputs["exit-code"], str(int(legacy)))

    def test_incomplete_deps_still_checks_severity_and_execution_independently(self):
        for findings, raw, threshold, failed, accepted in (
            (False, 1, "none", False, False),
            (True, 0, "high", False, False),
            (True, 1, "high", False, True),
            (True, 0, "none", False, True),
            (False, 2, "high", True, True),
            (False, 2, "high", False, False),
            (True, 1, "high", True, False),
        ):
            with self.subTest(findings=findings, raw=raw, threshold=threshold, failed=failed):
                doc = self.stub_document("deps-check", findings=findings, incomplete=True)
                doc["runs"][0]["invocations"][0]["executionSuccessful"] = not failed
                outputs = self.run_mode(
                    "deps-check", doc, raw, INPUT_FAIL_ON=threshold, INPUT_UPLOAD_SARIF="true",
                )
                if accepted:
                    self.assertEqual(outputs["sarif-file"], str(self.output))
                    self.assertEqual(outputs["raw-exit-code"], str(raw))
                    self.assertEqual(outputs["exit-code"], "2")
                    self.assertNotIn("upload-file", outputs)
                else:
                    self.assert_conflict(outputs, raw)

    @unittest.skipUnless(sys.version_info >= (3, 11), "requires tomllib")
    def test_deps_unknown_policy_threshold_requires_a_finding_to_block(self):
        policy = self.workspace / "vettalon.policy.toml"
        policy.write_text("schema_version = 1\n", encoding="utf-8")
        options = {"INPUT_POLICY": policy.name, "STUB_HELP": "  -p, --policy <PATH>", "INPUT_UPLOAD_SARIF": "true"}
        for incomplete in (False, True):
            for raw in (0, 1):
                with self.subTest(incomplete=incomplete, raw=raw):
                    self.output.unlink(missing_ok=True)
                    doc = self.stub_document("deps-check", incomplete=incomplete)
                    outputs = self.run_mode("deps-check", doc, raw, **options)
                    self.assertEqual(json.loads(outputs["effective-policy-summary"])["threshold"], "policy")
                    if raw == 1:
                        self.assert_conflict(outputs, raw)
                        self.assertFalse(self.output.exists())
                    else:
                        self.assertEqual(outputs["raw-exit-code"], "0")
                        self.assertEqual(outputs["sarif-file"], str(self.output))
                        self.assertEqual(outputs["exit-code"], "2" if incomplete else "0")
                        self.assertEqual(outputs["exit-reason"], "result-conflict" if incomplete else "passed")
                    if raw == 0 and not incomplete:
                        self.assertTrue(Path(outputs["upload-file"]).is_file())
                        result = self.run_action("--finish", RUN_CODE="0", RUN_REASON="passed",
                                                 UPLOAD_OUTCOME="success", UPLOAD_FILE=outputs["upload-file"])
                        self.assertEqual(result.returncode, 0)
                    else:
                        self.assertNotIn("upload-file", outputs)
                    self.assertFalse(list(self.root.glob("vettalon-upload-*")))

        doc = self.stub_document("deps-check", findings=True)
        doc["runs"][0]["results"][0]["properties"]["severity"] = "low"
        for raw in (0, 1):
            with self.subTest(finding="low", raw=raw):
                outputs = self.run_mode("deps-check", doc, raw, **{**options, "INPUT_UPLOAD_SARIF": "false"})
                self.assertEqual(outputs["exit-code"], str(raw))
                self.assertEqual(outputs["sarif-file"], str(self.output))

    @unittest.skipUnless(sys.version_info >= (3, 11), "requires tomllib")
    def test_policy_sections_unspecified_threshold_and_verification_input_sources(self):
        policy = self.workspace / "vettalon.policy.toml"
        policy.write_text(
            'schema_version = 1\n[defaults]\nfail_on = "low"\n'
            '[scan]\nfail_on = "critical"\n[toolchain]\nmin_severity = "high"\n'
            '[deps_check]\nfail_on = "medium"\n[verification_gate]\nmin_severity = "critical"\n',
            encoding="utf-8",
        )
        common = {"INPUT_POLICY": policy.name, "STUB_HELP": "  -p, --policy <PATH>"}
        for mode, threshold in (("scan", "critical"), ("deps-check", "medium"), ("toolchain", "high"),
                                ("verification-gate", "critical")):
            with self.subTest(mode=mode):
                outputs = self.run_mode(mode, self.stub_document(mode), **common)
                summary = json.loads(outputs["effective-policy-summary"])
                self.assertEqual(outputs["exit-code"], "0")
                self.assertEqual(summary["threshold"], threshold)
                self.assertEqual(summary["policy_source"], "repository")
                self.assertNotIn("--fail-on", self.calls()[-1])
                if mode == "verification-gate":
                    self.assertNotIn("--min-severity", self.calls()[-1])
                    self.assertNotIn("--min-evidence", self.calls()[-1])
        policy.write_text('schema_version = 1\n[defaults]\n', encoding="utf-8")
        for mode in ("scan", "deps-check", "toolchain"):
            outputs = self.run_mode(mode, self.stub_document(mode, findings=True), 0, **common)
            self.assertEqual(outputs["exit-code"], "0")
            self.assertEqual(json.loads(outputs["effective-policy-summary"])["threshold"], "policy")
        settings = (
            ("verification-min-severity", "high"), ("verification-min-evidence", "differential"),
            ("verification-allow-maintainer-confirmed", "false"),
        )
        defaults = {f"INPUT_{key.upper().replace('-', '_')}": self.action_default(key) for key, _ in settings}
        for has_policy in (False, True):
            baseline = common if has_policy else {}
            mode = "verification-gate"
            outputs = self.run_mode(mode, self.stub_document(mode), **{**defaults, **baseline})
            self.assertEqual(json.loads(outputs["effective-policy-summary"])["policy_source"],
                             "repository" if has_policy else "default")
            for key, value in settings:
                override = {**defaults, **baseline, f"INPUT_{key.upper().replace('-', '_')}": value}
                outputs = self.run_mode(mode, self.stub_document(mode), **override)
                self.assertEqual(outputs["exit-code"], "0")
                self.assertEqual(json.loads(outputs["effective-policy-summary"])["policy_source"],
                                 "input+repository" if has_policy else "input")

        policy.write_text('schema_version = 1\n[verification_gate]\nallow_maintainer_confirmed = true\n',
                          encoding="utf-8")
        outputs = self.run_mode(
            "verification-gate", self.stub_document("verification-gate"),
            INPUT_VERIFICATION_ALLOW_MAINTAINER_CONFIRMED="false", **common,
        )
        self.assertEqual(outputs["exit-reason"], "cli-unsupported")
        self.assertEqual(outputs["raw-exit-code"], "")
        outputs = self.run_mode(
            "verification-gate", self.stub_document("verification-gate"),
            INPUT_VERIFICATION_ALLOW_MAINTAINER_CONFIRMED="false",
            **{**common, "STUB_HELP": "  -p, --policy <PATH>\n    --no-allow-maintainer-confirmed"},
        )
        self.assertEqual(outputs["exit-code"], "0")
        self.assertIn("--no-allow-maintainer-confirmed", self.calls()[-1])

    def test_threshold_marker_preserves_default_and_explicit_empty_flags(self):
        for mode in ("toolchain", "scan"):
            for user_value in (self.action_default("fail-on"), "", "medium"):
                with self.subTest(mode=mode, user_value=user_value):
                    options = {"INPUT_FAIL_ON": user_value}
                    if mode == "scan":
                        options["INPUT_GATES"] = "severity>=high count>0"
                        doc = self.stub_document(mode)
                        audit = self.scan_audit(doc)
                        audit["summary"]["policy"] = [{"failed": False}]
                        options["STUB_AUDIT"] = json.dumps(audit)
                    else:
                        doc = self.stub_document(mode)
                    outputs = self.run_mode(mode, doc, **options)
                    self.assertEqual(outputs["exit-code"], "0")
                    args = self.calls()[-1]
                    summary = json.loads(outputs["effective-policy-summary"])
                    if user_value:
                        self.assertEqual(args[args.index("--fail-on") + 1], summary["threshold"])
                    else:
                        self.assertNotIn("--fail-on", args)
                        self.assertEqual(summary["threshold"], "none" if mode == "scan" else "high")

    def test_finish_cleanup_failure_keeps_result_outputs(self):
        unexpected_directory = self.root / "unexpected-directory"
        unexpected_directory.mkdir()
        for upload, code, reason in (
            ("success", 1, "threshold-blocked"), ("failure", 2, "upload-failed"),
            ("skipped", 2, "upload-failed"),
        ):
            with self.subTest(upload=upload):
                result = self.run_action("--finish", RUN_CODE="1", RUN_REASON="threshold-blocked",
                                         UPLOAD_FILE=str(unexpected_directory), UPLOAD_OUTCOME=upload)
                self.assertEqual(result.returncode, code)
                self.assertEqual(self.get_outputs(), {"exit-code": str(code), "exit-reason": reason})
                self.assertIn("::warning::", result.stdout)
        result = self.run_action("--finish", RUN_CODE="2", RUN_REASON="result-conflict",
                                 UPLOAD_FILE=str(unexpected_directory), UPLOAD_OUTCOME="skipped")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.get_outputs()["exit-reason"], "result-conflict")

    def test_toolchain_semver_and_help_boundaries(self):
        for version, accepted in (
            ("0.9.9", False), ("0.10.0-rc.1", False), ("0.010.0", False), ("0.10.1-01", False),
            ("v0.10.0+build.001", True), ("0.10.1-rc.1+001", True), ("0.10.1-alpha-01", True),
            ("0.10.1-alpha..1", False),
        ):
            with self.subTest(version=version):
                outputs = self.run_mode("toolchain", self.stub_document("toolchain"),
                                        STUB_VERSION=f"vettalon {version}")
                self.assertEqual(outputs["exit-reason"], "passed" if accepted else "cli-unsupported")
                if not accepted:
                    self.assertEqual(outputs["raw-exit-code"], "")
                    self.assertEqual(outputs["sarif-file"], "")
        for stage in ("STUB_VERSION_EXIT", "STUB_HELP_EXIT"):
            outputs = self.run_mode("toolchain", self.stub_document("toolchain"), **{stage: "1"})
            self.assertEqual(outputs["exit-reason"], "cli-unsupported")
            self.assertEqual(outputs["raw-exit-code"], "")
            self.assertEqual(outputs["sarif-file"], "")

    def test_preflight_paths_reject_escapes_and_invalid_values(self):
        link = self.workspace / "outside"
        link.symlink_to(self.audit)
        for field, reason in (("REPORT", "report-missing"), ("PUBLIC_KEY", "policy-invalid"),
                              ("RECEIPTS", "policy-invalid")):
            with self.subTest(field=field):
                options = {"INPUT_VERIFICATION_REPORT": str(self.audit), f"INPUT_VERIFICATION_{field}": link.name}
                result = self.run_action("--preflight", INPUT_MODE="verification-gate", **options)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(self.get_outputs()["exit-reason"], reason)
                self.assertFalse(self.calls())
        for options in (
            {"INPUT_CONFIG": "missing.toml"}, {"INPUT_CONFIG": "broken\rline"},
            {"INPUT_CONFIG": "broken\nline"}, {"INPUT_CONFIG": self.project.name},
            {"INPUT_MODE": "verification-gate", "INPUT_VERIFICATION_RECEIPTS": "missing"},
            {"INPUT_MODE": "verification-gate", "INPUT_VERIFICATION_RECEIPTS": "broken\rline"},
        ):
            result = self.run_action("--preflight", INPUT_VERIFICATION_REPORT=str(self.audit) if
                                     options.get("INPUT_MODE") else "", **options)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(self.get_outputs()["exit-reason"], "policy-invalid")
            self.assertFalse(self.calls())
        result = self.run_action("--preflight", INPUT_MODE="verification-gate",
                                 INPUT_VERIFICATION_REPORT=str(self.audit),
                                 INPUT_VERIFICATION_PUBLIC_KEY=str(self.audit),
                                 INPUT_VERIFICATION_RECEIPTS=str(self.root))
        self.assertEqual(result.returncode, 0)
        result = self.run_action("--preflight", INPUT_CONFIG=str(self.audit))
        self.assertEqual(result.returncode, 0)

    def test_preflight_rejects_nul_paths(self):
        for config in (
            {"CONFIG": "invalid\0name"},
            {"MODE": "verification-gate", "VERIFICATION_REPORT": str(self.audit),
             "VERIFICATION_RECEIPTS": "invalid\0name"},
        ):
            with self.subTest(mode=config.get("MODE", "scan")), patch(
                "run_action.setting", side_effect=lambda name, default="": config.get(name, default),
            ):
                with self.assertRaises(ReportError) as failure:
                    Inputs(self.workspace)
                self.assertEqual(failure.exception.reason, "policy-invalid")

    def test_sha_and_failure_diagnostics(self):
        fake_git = self.root / "git"
        fake_git.write_text("#!/bin/bash\nprintf '%s\\r\\n' \"$STUB_SHA\"\n", encoding="utf-8")
        fake_git.chmod(0o700)
        fake_python = self.root / "python3"
        fake_python.write_text("#!/bin/bash\nexit 1\n", encoding="utf-8")
        fake_python.chmod(0o700)
        for platform, reason in (("Windows", "unsupported-os"), ("Linux", "cli-unsupported")):
            for sha in ("f" * 40, "a" * 64, "B" * 40, "b" * 41, "invalid\nexit-code=0"):
                result = self.run_action("--preflight", RUNNER_OS=platform, STUB_SHA=sha)
                self.assertEqual(result.returncode, 2)
                outputs = self.get_outputs()
                self.assertEqual(outputs["tested-sha"], sha if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha) else "")
                self.assertEqual(outputs["exit-reason"], reason)
        fake_git.unlink()
        fake_python.unlink()
        diagnostics = (
            f"::warning::discard this workflow command\nerror: error detail at {self.workspace}/config.toml\n"
            f"error: rejected {self.home}/file " + "x" * 1500 + "\n"
        )
        result = self.run_action(INPUT_MODE="deps-check", STUB_EXIT="2", STUB_DIAGNOSTICS=diagnostics)
        self.assertEqual(self.get_outputs()["raw-exit-code"], "2")
        self.assertIn("error detail", result.stderr)
        self.assertIn("[runner path]", result.stderr)
        self.assertNotIn(str(self.workspace), result.stderr)
        self.assertNotIn(str(self.home), result.stderr)
        self.assertNotIn("discard this workflow command", result.stderr)
        self.assertLess(len(result.stderr), 850)

    def test_publication_error_emits_sanitized_cli_diagnostics(self):
        diagnostics = (
            f"::warning::discard workflow command\nerror: report detail at {self.workspace}/audit.json\n"
            f"error: output at {self.home}/file " + "x" * 1500 + "\n"
        )
        for raw in (0, 1, 127):
            with self.subTest(raw=raw):
                result = self.run_action(INPUT_MODE="deps-check", STUB_EXIT=str(raw), STUB_DIAGNOSTICS=diagnostics)
                self.assertEqual(result.returncode, 0)
                outputs = self.get_outputs()
                self.assertEqual(outputs["exit-code"], "2")
                self.assertEqual(outputs["exit-reason"], "report-missing")
                self.assertEqual(outputs["raw-exit-code"], str(raw))
                self.assertEqual(outputs["sarif-file"], "")
                self.assertNotIn("upload-file", outputs)
                self.assertIn("CLI diagnostic: error: report detail", result.stderr)
                self.assertIn("[runner path]", result.stderr)
                self.assertNotIn(str(self.workspace), result.stderr)
                self.assertNotIn(str(self.home), result.stderr)
                self.assertNotIn("discard workflow command", result.stderr)
                self.assertLess(len(result.stderr), 850)

    def test_upload_guard_and_release_notes(self):
        action = (ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertRegex(action, r"id: upload\n\s+if: [^\n]*steps\.run\.outputs\.exit-code != '2'")
        self.assertRegex(
            action,
            r"id: upload\n\s+if: [^\n]*steps\.run\.outcome == 'success'"
            r"[^\n]*inputs\.upload-sarif == 'true'"
            r"[^\n]*steps\.run\.outputs\.upload-file != ''"
            r"[^\n]*\(steps\.run\.outputs\.effective-exit-code == '0' \|\| steps\.run\.outputs\.effective-exit-code == '1'\)",
        )
        for path in (ROOT / "action.yml", ROOT / ".github" / "workflows" / "test.yml"):
            text = path.read_text(encoding="utf-8")
            for match in re.finditer(r"uses:\s*([^\s#]+)", text):
                ref = match.group(1)
                if ref == "./":
                    continue
                self.assertRegex(ref, r"@[0-9a-f]{40}$", f"Unpinned action in {path.name}: {ref}")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        release = changelog.split("## [1.2.0]", 1)[1].split("## [1.1.0]", 1)[0]
        self.assertIn("[Blocking Mode & Break-Glass Responsibility](README.md#", release)
        self.assertIn("[Evidence-Backed Filtering](README.md#", release)
        self.assertIn("indirect or consequential damages", release)
        self.assertIn("Unverified findings still require triage", release)
        release_130 = changelog.split("## [1.3.0]", 1)[1].split("## [1.2.0]", 1)[0]
        self.assertIn("ast-slice-mode", release_130)
        self.assertIn("ast-slice-diagnostics-file", release_130)
        self.assertIn("GITHUB_STEP_SUMMARY", release_130)
        self.assertIn("publicly visible", release_130)
        self.assertIn("zero false positives or zero false negatives", release_130)
        self.assertIn("audit-supporting technical evidence only", release_130)
        self.assertIn("break-glass override policies remain customer-owned", release_130)

    def ast_scan_pair(
        self, *, findings=True, total_units=1, evaluated=1, skipped=0, incomplete=0,
        incomplete_reasons=None, by_finding=None, include_gate=True, run_incomplete=False,
    ):
        doc = self.stub_document("scan", findings=findings, incomplete=run_incomplete)
        run = doc["runs"][0]
        audit = self.scan_audit(doc)
        if findings:
            audit["findings"][0]["id"] = "semgrep-fixture-1"
            audit["findings"][0]["file"] = "app.ts"
            audit["findings"][0]["line"] = 3
        ast_summary = {
            "total_units": total_units,
            "evaluated": evaluated,
            "skipped": skipped,
            "incomplete": incomplete,
            "incomplete_reasons": dict(incomplete_reasons or {}),
        }
        run["properties"]["vettalon"] = {}
        if include_gate:
            active = int(findings)
            run["properties"]["vettalon"]["verification_gate"] = {
                "total_active_findings": active,
                "verified_backed_count": 0,
                "unverified_denominator": active,
                "maintainer_confirmed_count": 0,
                "maintainer_confirmed_is_overlapping": True,
                "rejected_receipt_count": 0,
                "rejected_receipts": [],
                "gate_verdict": "pass",
                "incomplete_reasons": [],
            }
            if findings:
                run["results"][0]["properties"]["vettalon"] = {
                    "verified_backed": False,
                    "trust_tier": "static_only",
                    "maintainer_confirmed": False,
                }
        if by_finding is not None or total_units or evaluated or skipped or incomplete or incomplete_reasons:
            run["properties"]["vettalon"]["ast_slice"] = dict(ast_summary)
            audit["ast_slice"] = {**ast_summary, "by_finding": by_finding or {}}
            if findings:
                run["results"][0]["properties"]["vettalon_ast_slice"] = {
                    "evidence_kind": "static_ast_evidence",
                    "status": "incomplete" if incomplete else ("evaluated" if evaluated else "skipped"),
                }
        return doc, audit

    def test_ast_slice_preflight_validation_and_mode_restriction(self):
        for bad_value in ("on", "true", "invalid", " shadow "):
            with self.subTest(bad_value=bad_value):
                res = self.run_action("--preflight", INPUT_MODE="scan", INPUT_AST_SLICE_MODE=bad_value)
                self.assertEqual(res.returncode, 2)
                self.assertEqual(self.get_outputs()["exit-reason"], "invalid-input")
                self.assertEqual(self.calls(), [])
        for mode in ("toolchain", "deps-check", "verification-gate"):
            for ast_mode in ("shadow", "strict", "SHADOW", "STRICT"):
                with self.subTest(mode=mode, ast_mode=ast_mode):
                    extra = {"INPUT_VERIFICATION_REPORT": str(self.audit)} if mode == "verification-gate" else {}
                    res = self.run_action(
                        "--preflight", INPUT_MODE=mode, INPUT_AST_SLICE_MODE=ast_mode, **extra,
                    )
                    self.assertEqual(res.returncode, 2)
                    self.assertEqual(self.get_outputs()["exit-reason"], "invalid-input")
                    self.assertEqual(self.calls(), [])
        for raw, expected in (("OFF", "off"), ("Shadow", "shadow"), ("STRICT", "strict")):
            with self.subTest(raw=raw):
                res = self.run_action("--preflight", INPUT_MODE="scan", INPUT_AST_SLICE_MODE=raw)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(self.get_outputs()["ast-slice-mode"], expected)

    def test_ast_slice_version_and_help_capability_gate(self):
        full_help = "      --ast-slice\n      --ast-slice-strict\n"
        shadow_only_help = "      --ast-slice\n"
        doc, audit = self.ast_scan_pair(findings=False, total_units=0, evaluated=0, by_finding={})
        doc["runs"][0]["properties"]["vettalon"]["ast_slice"] = {
            "total_units": 0, "evaluated": 0, "skipped": 0, "incomplete": 0, "incomplete_reasons": {},
        }
        audit["ast_slice"] = {
            "total_units": 0, "evaluated": 0, "skipped": 0, "incomplete": 0,
            "incomplete_reasons": {}, "by_finding": {},
        }
        for version, accepted in (
            ("0.14.9", False), ("0.15.0-rc.1", False), ("0.15.0-alpha.1", False),
            ("0.15.1-rc.1", False), ("0.16.0-beta.2", False),
            ("0.15.0", True), ("v0.15.0+build.1", True), ("0.15.1", True), ("0.15.1+meta.2", True),
        ):
            with self.subTest(version=version):
                outputs = self.run_mode(
                    "scan", doc, 0,
                    INPUT_AST_SLICE_MODE="shadow",
                    STUB_VERSION=f"vettalon {version}",
                    STUB_HELP=full_help,
                    STUB_AUDIT=json.dumps(audit),
                )
                self.assertEqual(outputs["exit-reason"], "passed" if accepted else "cli-unsupported")
                if not accepted:
                    self.assertEqual(outputs["exit-code"], "2")
                    self.assertEqual(outputs["effective-exit-code"], "2")
                    self.assertEqual(outputs["raw-exit-code"], "")
                    self.assertEqual(outputs["sarif-file"], "")
                    self.assertNotIn("upload-file", outputs)
        # Missing --ast-slice in help must fail closed with cli-unsupported (never downgrade to off).
        outputs = self.run_mode(
            "scan", doc, 0, INPUT_AST_SLICE_MODE="shadow",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP="usage", STUB_AUDIT=json.dumps(audit),
        )
        self.assertEqual(outputs["exit-reason"], "cli-unsupported")
        self.assertEqual(outputs["raw-exit-code"], "")
        # Missing --ast-slice-strict for strict mode must fail closed with cli-unsupported.
        outputs = self.run_mode(
            "scan", doc, 0, INPUT_AST_SLICE_MODE="strict",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=shadow_only_help, STUB_AUDIT=json.dumps(audit),
        )
        self.assertEqual(outputs["exit-reason"], "cli-unsupported")
        self.assertEqual(outputs["raw-exit-code"], "")

    def test_ast_slice_argv_and_off_vs_shadow_denominator_parity(self):
        full_help = "      --ast-slice\n      --ast-slice-strict\n"
        off_doc, off_audit = self.ast_scan_pair(findings=True, total_units=0, evaluated=0)
        off_out = self.run_mode(
            "scan", off_doc, 0,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="off",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(off_audit),
        )
        off_args = self.calls()[-1]
        self.assertNotIn("--ast-slice", off_args)
        self.assertNotIn("--ast-slice-strict", off_args)
        self.assertEqual(off_out["ast-slice-mode"], "off")
        self.assertEqual(off_out["ast-slice-diagnostics-file"], "")

        sh_doc, sh_audit = self.ast_scan_pair(
            findings=True, total_units=1, evaluated=1,
            by_finding={"semgrep-fixture-1": {
                "evidence_kind": "static_ast_evidence", "status": "evaluated",
                "chain": [{"path": "app.ts", "line": 3, "byte_start": 10, "byte_end": 14}],
            }},
        )
        sh_out = self.run_mode(
            "scan", sh_doc, 0,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(sh_audit),
        )
        sh_args = self.calls()[-1]
        self.assertIn("--ast-slice", sh_args)
        self.assertNotIn("--ast-slice-strict", sh_args)
        self.assertLess(sh_args.index("--ast-slice"), sh_args.index("--"))
        self.assertEqual(sh_out["ast-slice-mode"], "shadow")
        self.assertEqual(json.loads(sh_out["effective-policy-summary"])["ast_slice_mode"], "shadow")
        self.assertTrue(Path(sh_out["ast-slice-diagnostics-file"]).is_file())
        # VerifiedGate denominator N = V + U must be identical between off and shadow.
        for key in ("verification-total-active", "verification-verified-backed", "verification-unverified-denominator"):
            self.assertEqual(off_out[key], sh_out[key])
        self.assertEqual(sh_out["verification-total-active"], "1")
        self.assertEqual(sh_out["verification-verified-backed"], "0")
        self.assertEqual(sh_out["verification-unverified-denominator"], "1")

        # Strict clean passes both --ast-slice and --ast-slice-strict before --.
        st_out = self.run_mode(
            "scan", sh_doc, 0,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="strict",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(sh_audit),
        )
        st_args = self.calls()[-1]
        self.assertIn("--ast-slice", st_args)
        self.assertIn("--ast-slice-strict", st_args)
        self.assertLess(st_args.index("--ast-slice-strict"), st_args.index("--"))
        self.assertEqual(st_out["exit-code"], "0")
        self.assertEqual(st_out["effective-exit-code"], "0")

        # Reject static_ast_evidence falsely incrementing verified_backed credit.
        bad_doc, bad_audit = self.ast_scan_pair(
            findings=True, total_units=1, evaluated=1,
            by_finding={"semgrep-fixture-1": {"evidence_kind": "static_ast_evidence", "status": "evaluated"}},
        )
        bad_doc["runs"][0]["results"][0]["properties"]["vettalon"]["verified_backed"] = True
        bad_doc["runs"][0]["properties"]["vettalon"]["verification_gate"]["verified_backed_count"] = 1
        bad_doc["runs"][0]["properties"]["vettalon"]["verification_gate"]["unverified_denominator"] = 0
        bad_out = self.run_mode(
            "scan", bad_doc, 0, INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(bad_audit),
        )
        self.assert_conflict(bad_out, 0)

        # Reject aggregate-only V/U inflation while per-finding flags stay unverified (H1).
        inflated_doc, inflated_audit = self.ast_scan_pair(
            findings=True, total_units=1, evaluated=1,
            by_finding={"semgrep-fixture-1": {"evidence_kind": "static_ast_evidence", "status": "evaluated"}},
        )
        inflated_doc["runs"][0]["properties"]["vettalon"]["verification_gate"]["verified_backed_count"] = 1
        inflated_doc["runs"][0]["properties"]["vettalon"]["verification_gate"]["unverified_denominator"] = 0
        self.output.unlink(missing_ok=True)
        inflated_out = self.run_mode(
            "scan", inflated_doc, 0, INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(inflated_audit),
        )
        self.assert_conflict(inflated_out, 0)
        self.assertNotIn("verification-verified-backed", inflated_out)
        self.assertFalse(self.output.exists())

        # Accept valid mixed-evidence scan: 1 differential_verified + 1 static_only -> N=2, V=1, U=1 (H1).
        mixed_doc, mixed_audit = self.ast_scan_pair(
            findings=True, total_units=2, evaluated=2,
            by_finding={
                "semgrep-fixture-1": {"evidence_kind": "static_ast_evidence", "status": "evaluated"},
                "semgrep-fixture-2": {"evidence_kind": "static_ast_evidence", "status": "evaluated"},
            },
        )
        second_result = json.loads(json.dumps(mixed_doc["runs"][0]["results"][0]))
        second_result["partialFingerprints"]["vettalonRootCause/v1"] = "fixture-fingerprint-2"
        second_result["properties"]["vettalon"] = {
            "verified_backed": True,
            "trust_tier": "differential_verified",
            "maintainer_confirmed": False,
        }
        mixed_doc["runs"][0]["results"].append(second_result)
        mixed_doc["runs"][0]["properties"]["vettalon"]["verification_gate"].update({
            "total_active_findings": 2,
            "verified_backed_count": 1,
            "unverified_denominator": 1,
        })
        second_finding = json.loads(json.dumps(mixed_audit["findings"][0]))
        second_finding["id"] = "semgrep-fixture-2"
        second_finding["root_fingerprint"] = "fixture-fingerprint-2"
        mixed_audit["findings"].append(second_finding)
        mixed_audit["summary"]["total_findings"] = 2
        mixed_audit["summary"]["by_severity"]["high"] = 2
        mixed_out = self.run_mode(
            "scan", mixed_doc, 0, INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(mixed_audit),
        )
        self.assertEqual(mixed_out["exit-code"], "0")
        self.assertEqual(mixed_out["verification-total-active"], "2")
        self.assertEqual(mixed_out["verification-verified-backed"], "1")
        self.assertEqual(mixed_out["verification-unverified-denominator"], "1")

        # Reject audit vs SARIF AST count mismatch.
        mismatch_doc, mismatch_audit = self.ast_scan_pair(
            findings=True, total_units=1, evaluated=1,
            by_finding={"semgrep-fixture-1": {"evidence_kind": "static_ast_evidence", "status": "evaluated"}},
        )
        mismatch_doc["runs"][0]["properties"]["vettalon"]["ast_slice"]["evaluated"] = 0
        mismatch_doc["runs"][0]["properties"]["vettalon"]["ast_slice"]["skipped"] = 1
        mm_out = self.run_mode(
            "scan", mismatch_doc, 0, INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(mismatch_audit),
        )
        self.assert_conflict(mm_out, 0)

    def test_ast_slice_strict_exit_2_diagnostics_and_upload_ban(self):
        full_help = "      --ast-slice\n      --ast-slice-strict\n"
        # (a) Consistent SARIF + audit JSON with parse_error -> ast-slice-syntax-error, upload banned.
        doc, audit = self.ast_scan_pair(
            findings=True, total_units=1, evaluated=0, incomplete=1,
            incomplete_reasons={"parse_error": 1},
            by_finding={"semgrep-fixture-1": {
                "evidence_kind": "static_ast_evidence", "status": "incomplete", "reason": "parse_error",
            }},
        )
        outputs = self.run_mode(
            "scan", doc, 2,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="strict", INPUT_UPLOAD_SARIF="TRUE",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit),
        )
        self.assertEqual(outputs["exit-code"], "2")
        self.assertEqual(outputs["effective-exit-code"], "2")
        self.assertEqual(outputs["raw-exit-code"], "2")
        self.assertEqual(outputs["exit-reason"], "ast-slice-syntax-error")
        self.assertEqual(outputs["sarif-file"], str(self.output))
        self.assertNotIn("upload-file", outputs)
        self.assertFalse(list(self.root.glob("vettalon-upload-*")))
        diag = json.loads(Path(outputs["ast-slice-diagnostics-file"]).read_text(encoding="utf-8"))
        self.assertEqual(diag["ast_slice_mode"], "strict")
        self.assertEqual(diag["effective_exit_code"], 2)
        self.assertEqual(diag["exit_reason"], "ast-slice-syntax-error")
        self.assertEqual(diag["ast_slice_summary"]["incomplete"], 1)
        self.assertEqual(diag["ast_slice_summary"]["incomplete_reasons"], {"parse_error": 1})

        # Non-parse allowlisted incomplete reason -> ast-slice-incomplete.
        doc_budget, audit_budget = self.ast_scan_pair(
            findings=True, total_units=1, evaluated=0, incomplete=1,
            incomplete_reasons={"scan_budget_exhausted": 1},
            by_finding={"semgrep-fixture-1": {
                "evidence_kind": "static_ast_evidence", "status": "incomplete", "reason": "scan_budget_exhausted",
            }},
        )
        out_budget = self.run_mode(
            "scan", doc_budget, 2,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="strict", INPUT_UPLOAD_SARIF="true",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit_budget),
        )
        self.assertEqual(out_budget["exit-reason"], "ast-slice-incomplete")
        self.assertNotIn("upload-file", out_budget)

        # Unknown AST incomplete reason string is collapsed into fixed unknown_reason bucket (H2).
        doc_unknown, audit_unknown = self.ast_scan_pair(
            findings=True, total_units=1, evaluated=0, incomplete=1,
            incomplete_reasons={"custom_unlisted_reason_secret_hint": 1},
            by_finding={"semgrep-fixture-1": {
                "evidence_kind": "static_ast_evidence", "status": "incomplete",
                "reason": "custom_unlisted_reason_secret_hint",
            }},
        )
        out_unknown = self.run_mode(
            "scan", doc_unknown, 2,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="strict", INPUT_UPLOAD_SARIF="true",
            GITHUB_RUN_ID="777", GITHUB_RUN_ATTEMPT="1",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit_unknown),
        )
        self.assertEqual(out_unknown["exit-reason"], "ast-slice-incomplete")
        diag_unknown_text = Path(out_unknown["ast-slice-diagnostics-file"]).read_text(encoding="utf-8")
        self.assertNotIn("custom_unlisted_reason_secret_hint", diag_unknown_text)
        self.assertEqual(
            json.loads(diag_unknown_text)["ast_slice_summary"]["incomplete_reasons"],
            {"unknown_reason": 1},
        )
        sum_unknown = self.root / "summary-unknown-reason.md"
        self.run_action(
            "--finish", RUN_CODE="2", RUN_REASON="ast-slice-incomplete", RUN_OUTCOME="success",
            UPLOAD_OUTCOME="skipped", GITHUB_STEP_SUMMARY=str(sum_unknown),
            GITHUB_RUN_ID="777", GITHUB_RUN_ATTEMPT="1",
            SUMMARY_MODE="scan", SUMMARY_AST_SLICE_MODE="strict", SUMMARY_TESTED_SHA=self.sha,
            SUMMARY_DIAGNOSTICS_FILE=out_unknown["ast-slice-diagnostics-file"],
            SUMMARY_INVOCATION_ID=out_unknown["ast-slice-invocation-id"],
            SUMMARY_EVIDENCE_BASIS=out_unknown["verification-evidence-basis"],
        )
        md_unknown = sum_unknown.read_text(encoding="utf-8")
        self.assertNotIn("custom_unlisted_reason_secret_hint", md_unknown)
        self.assertIn("unknown_reason=1", md_unknown)

        # (b) Missing SARIF + valid audit JSON with parse_error -> preserves syntax error, N/V/U unavailable, stale SARIF untouched.
        self.output.write_text("stale prior sarif", encoding="utf-8")
        out_no_sarif = self.run_mode(
            "scan", None, 2,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="strict", INPUT_UPLOAD_SARIF="true",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit),
        )
        self.assertEqual(out_no_sarif["exit-code"], "2")
        self.assertEqual(out_no_sarif["effective-exit-code"], "2")
        self.assertEqual(out_no_sarif["exit-reason"], "ast-slice-syntax-error")
        self.assertEqual(out_no_sarif["sarif-file"], "")
        self.assertNotIn("upload-file", out_no_sarif)
        self.assertNotIn("verification-total-active", out_no_sarif)
        self.assertEqual(self.output.read_text(encoding="utf-8"), "stale prior sarif")
        diag_no_sarif = json.loads(Path(out_no_sarif["ast-slice-diagnostics-file"]).read_text(encoding="utf-8"))
        self.assertIsNone(diag_no_sarif["verification_gate"])
        self.assertEqual(diag_no_sarif["ast_slice_summary"]["incomplete"], 1)

        # (c) Malformed SARIF + malformed audit JSON -> report-invalid, neutral fallback diagnostics, N/V/U unavailable.
        out_bad = self.run_mode(
            "scan", "{not-json", 2,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="strict", INPUT_UPLOAD_SARIF="true",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT="{broken",
        )
        self.assertEqual(out_bad["exit-code"], "2")
        self.assertEqual(out_bad["exit-reason"], "report-invalid")
        self.assertEqual(out_bad["sarif-file"], "")
        self.assertNotIn("upload-file", out_bad)
        self.assertNotIn("verification-total-active", out_bad)
        diag_bad = json.loads(Path(out_bad["ast-slice-diagnostics-file"]).read_text(encoding="utf-8"))
        self.assertIsNone(diag_bad["ast_slice_summary"])
        self.assertIsNone(diag_bad["verification_gate"])

        # (d) Missing both SARIF and audit JSON -> report-missing, never guessed as syntax error.
        out_missing = self.run_mode(
            "scan", None, 2,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="strict", INPUT_UPLOAD_SARIF="true",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help,
        )
        self.assertEqual(out_missing["exit-code"], "2")
        self.assertEqual(out_missing["exit-reason"], "report-missing")
        self.assertEqual(out_missing["sarif-file"], "")
        self.assertNotIn("upload-file", out_missing)
        self.assertNotIn("verification-total-active", out_missing)

        # (e) Strict incomplete > 0 contradicting raw exit 0 -> result-conflict, no upload.
        out_conflict = self.run_mode(
            "scan", doc, 0,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="strict", INPUT_UPLOAD_SARIF="true",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit),
        )
        self.assert_conflict(out_conflict, 0)

    def test_ast_slice_attempt_isolation_and_step_outcome_propagation(self):
        full_help = "      --ast-slice\n      --ast-slice-strict\n"
        doc, audit = self.ast_scan_pair(
            findings=True, total_units=1, evaluated=1,
            by_finding={"semgrep-fixture-1": {"evidence_kind": "static_ast_evidence", "status": "evaluated"}},
        )
        # Same run ID and attempt, two separate invocations -> distinct nonce directories.
        first = self.run_mode(
            "scan", doc, 0, INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow",
            GITHUB_RUN_ID="987654", GITHUB_RUN_ATTEMPT="1",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit),
        )
        second = self.run_mode(
            "scan", doc, 0, INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow",
            GITHUB_RUN_ID="987654", GITHUB_RUN_ATTEMPT="1",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit),
        )
        attempt2 = self.run_mode(
            "scan", doc, 0, INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow",
            GITHUB_RUN_ID="987654", GITHUB_RUN_ATTEMPT="2",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit),
        )
        paths = [
            Path(first["ast-slice-diagnostics-file"]),
            Path(second["ast-slice-diagnostics-file"]),
            Path(attempt2["ast-slice-diagnostics-file"]),
        ]
        self.assertEqual(len({str(p) for p in paths}), 3)
        self.assertIn("987654-a1-", str(paths[0]))
        self.assertIn("987654-a2-", str(paths[2]))
        self.assertEqual(json.loads(paths[2].read_text(encoding="utf-8"))["run_attempt"], "2")

        # Aborted or failed run step ALWAYS resolves to exit 2 in --finish, never green.
        for outcome in ("failure", "cancelled"):
            with self.subTest(outcome=outcome):
                res = self.run_action(
                    "--finish", RUN_CODE="0", RUN_REASON="passed",
                    RUN_OUTCOME=outcome, UPLOAD_OUTCOME="skipped",
                )
                self.assertEqual(res.returncode, 2)
                self.assertEqual(self.get_outputs(), {"exit-code": "2", "exit-reason": "report-invalid"})

        # Local diagnostics file must NOT be removed by --finish.
        res = self.run_action(
            "--finish", RUN_CODE="2", RUN_REASON="ast-slice-syntax-error",
            RUN_OUTCOME="success", UPLOAD_OUTCOME="skipped",
            SUMMARY_DIAGNOSTICS_FILE=str(paths[0]),
            SUMMARY_INVOCATION_ID=first["ast-slice-invocation-id"],
        )
        self.assertEqual(res.returncode, 2)
        self.assertTrue(paths[0].is_file())

        # M2: Passing a valid diagnostics file from a different attempt or different invocation
        # within the same attempt must be rejected on readback and rendered as unavailable.
        for label, env_override in (
            ("different-attempt", {
                "GITHUB_RUN_ID": "987654", "GITHUB_RUN_ATTEMPT": "2",
                "SUMMARY_DIAGNOSTICS_FILE": str(paths[0]),
                "SUMMARY_INVOCATION_ID": first["ast-slice-invocation-id"],
            }),
            ("same-attempt-different-invocation", {
                "GITHUB_RUN_ID": "987654", "GITHUB_RUN_ATTEMPT": "1",
                "SUMMARY_DIAGNOSTICS_FILE": str(paths[0]),
                "SUMMARY_INVOCATION_ID": second["ast-slice-invocation-id"],
            }),
            ("different-run-id", {
                "GITHUB_RUN_ID": "111111", "GITHUB_RUN_ATTEMPT": "1",
                "SUMMARY_DIAGNOSTICS_FILE": str(paths[0]),
                "SUMMARY_INVOCATION_ID": first["ast-slice-invocation-id"],
            }),
        ):
            with self.subTest(label=label):
                mismatch_summary = self.root / f"summary-{label}.md"
                res_mm = self.run_action(
                    "--finish", RUN_CODE="0", RUN_REASON="passed", RUN_OUTCOME="success",
                    UPLOAD_OUTCOME="skipped", GITHUB_STEP_SUMMARY=str(mismatch_summary),
                    SUMMARY_MODE="scan", SUMMARY_AST_SLICE_MODE="shadow",
                    SUMMARY_TESTED_SHA=self.sha, **env_override,
                )
                self.assertEqual(res_mm.returncode, 0)
                md_mm = mismatch_summary.read_text(encoding="utf-8")
                self.assertIn("| VerifiedGate (`N = V + U`) | `unavailable` |", md_mm)
                self.assertIn("| AST Slice Summary | `unavailable` |", md_mm)

    def test_redacted_job_summary_leak_prevention_and_disclaimers(self):
        full_help = "      --ast-slice\n      --ast-slice-strict\n"
        summary_file = self.root / "step-summary.md"
        secret_canary = "sk-live-CANARYSECRET9988776655"
        stderr_canary = "RAW_STDERR_CANARY_DO_NOT_LEAK"
        snippet_canary = "SNIPPET_CANARY_EVAL_EXEC"
        message_canary = "FREE_TEXT_FINDING_MESSAGE_CANARY"

        outside_dir = self.home / "outside-secret"
        outside_dir.mkdir()
        (outside_dir / "leak.ts").write_text("export const x = 1;\n", encoding="utf-8")
        (self.project / "escape-link").symlink_to(outside_dir, target_is_directory=True)
        (self.project / "safe_app.ts").write_text("export const ok = 1;\n", encoding="utf-8")
        # Workspace-internal file and directory symlinks must also be rejected (H2).
        (self.project / "internal_file_link.ts").symlink_to(self.project / "safe_app.ts")
        real_sub = self.project / "real_sub"
        real_sub.mkdir()
        (real_sub / "inside.ts").write_text("export const y = 2;\n", encoding="utf-8")
        (self.project / "internal_dir_link").symlink_to(real_sub, target_is_directory=True)

        doc, audit = self.ast_scan_pair(
            findings=True, total_units=1, evaluated=0, incomplete=1,
            incomplete_reasons={"parse_error": 1},
            by_finding={"semgrep-fixture-1": {
                "evidence_kind": "static_ast_evidence",
                "status": "incomplete",
                "reason": "parse_error",
                "chain": [
                    {"path": "safe_app.ts", "line": 42},
                    {"path": "dir/[x](y)<tag>.ts", "line": 7},
                    {"path": "internal_file_link.ts", "line": 8},
                    {"path": "internal_dir_link/inside.ts", "line": 9},
                    {"path": "c1\x85ctrl.ts", "line": 10},
                    {"path": "../outside/leak.ts", "line": 1},
                    {"path": "escape-link/leak.ts", "line": 2},
                    {"path": ".env.production", "line": 3},
                    {"path": f"dir/{secret_canary}.ts", "line": 4},
                    {"path": "bad\ncontrol.ts", "line": 5},
                    {"path": "/etc/passwd", "line": 6},
                ],
            }},
        )
        doc["runs"][0]["results"][0]["message"]["text"] = message_canary
        audit["findings"][0]["snippet"] = snippet_canary
        audit["findings"][0]["title"] = message_canary

        outputs = self.run_mode(
            "scan", doc, 2,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="strict", INPUT_UPLOAD_SARIF="true",
            GITHUB_RUN_ID="555", GITHUB_RUN_ATTEMPT="3",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help,
            STUB_AUDIT=json.dumps(audit),
            STUB_DIAGNOSTICS=f"error: {stderr_canary} {secret_canary} {self.workspace}/secret.ts\n",
        )
        diag_path = outputs["ast-slice-diagnostics-file"]
        diag_text = Path(diag_path).read_text(encoding="utf-8")
        for canary in (secret_canary, stderr_canary, snippet_canary, message_canary,
                       str(self.workspace), str(self.home), "escape-link",
                       "internal_file_link", "internal_dir_link", "c1\x85ctrl",
                       ".env.production", "/etc/passwd"):
            self.assertNotIn(canary, diag_text)

        res = self.run_action(
            "--finish",
            RUN_CODE=outputs["exit-code"],
            RUN_REASON=outputs["exit-reason"],
            RUN_OUTCOME="success",
            UPLOAD_OUTCOME="skipped",
            GITHUB_STEP_SUMMARY=str(summary_file),
            GITHUB_RUN_ID="555",
            GITHUB_RUN_ATTEMPT="3",
            SUMMARY_MODE="scan",
            SUMMARY_AST_SLICE_MODE=outputs["ast-slice-mode"],
            SUMMARY_TESTED_SHA=outputs["tested-sha"],
            SUMMARY_DIAGNOSTICS_FILE=diag_path,
            SUMMARY_INVOCATION_ID=outputs["ast-slice-invocation-id"],
            SUMMARY_EVIDENCE_BASIS=outputs["verification-evidence-basis"],
            SUMMARY_VERIFICATION_TOTAL=outputs["verification-total-active"],
            SUMMARY_VERIFICATION_BACKED=outputs["verification-verified-backed"],
            SUMMARY_VERIFICATION_UNVERIFIED=outputs["verification-unverified-denominator"],
        )
        self.assertEqual(res.returncode, 2)
        md = summary_file.read_text(encoding="utf-8")
        for canary in (secret_canary, stderr_canary, snippet_canary, message_canary,
                       str(self.workspace), str(self.home), "escape-link",
                       "internal_file_link", "internal_dir_link", "c1\x85ctrl",
                       ".env.production", "/etc/passwd"):
            self.assertNotIn(canary, md)
        self.assertIn("ast-slice-syntax-error", md)
        self.assertIn("N=1, V=0, U=1", md)
        self.assertIn("v=differential_receipts;block=verified_only", md)
        self.assertIn("static_ast_evidence", md)
        self.assertIn("total_units=1", md)
        self.assertIn("filtered_out_by_ast_slice=0", md)
        self.assertIn("parse_error=1", md)
        self.assertIn("safe\\_app.ts", md)
        self.assertNotIn("<tag>", md)
        self.assertIn("&lt;tag&gt;", md)
        self.assertIn("\\[x\\]\\(y\\)", md)
        self.assertIn("Dudu Technology Ltd.", md)
        self.assertIn("public workflow artifact", md)
        self.assertIn("False-Negative Trade-Off", md)
        self.assertIn("Unverified != Safe", md)
        self.assertIn("Non-Certification & Break-Glass Policy", md)

        # R2-M2: Distinguish V evidence basis from blocking threshold policy across modes.
        vg_out = self.run_mode(
            "verification-gate", self.stub_document("verification-gate", findings=True, verdict="block"), 1,
            INPUT_VERIFICATION_ALLOW_MAINTAINER_CONFIRMED="true",
        )
        self.assertEqual(
            vg_out["verification-evidence-basis"],
            "v=differential_receipts;block=verified_or_maintainer_confirmed",
        )
        summary_confirmed = self.root / "summary-confirmed.md"
        res_c = self.run_action(
            "--finish", RUN_CODE="1", RUN_REASON="threshold-blocked", RUN_OUTCOME="success",
            UPLOAD_OUTCOME="skipped", GITHUB_STEP_SUMMARY=str(summary_confirmed),
            SUMMARY_MODE="verification-gate", SUMMARY_AST_SLICE_MODE="off", SUMMARY_TESTED_SHA=self.sha,
            SUMMARY_EVIDENCE_BASIS=vg_out["verification-evidence-basis"],
            SUMMARY_VERIFICATION_TOTAL=vg_out["verification-total-active"],
            SUMMARY_VERIFICATION_BACKED=vg_out["verification-verified-backed"],
            SUMMARY_VERIFICATION_UNVERIFIED=vg_out["verification-unverified-denominator"],
        )
        self.assertEqual(res_c.returncode, 1)
        md_c = summary_confirmed.read_text(encoding="utf-8")
        self.assertIn("v=differential_receipts;block=verified_or_maintainer_confirmed", md_c)

        # Explicit min-evidence=confirmed keeps V on differential receipts while blocking on maintainer_confirmed_only.
        vg_conf_only = self.run_mode(
            "verification-gate", self.stub_document("verification-gate", findings=True, verdict="block"), 1,
            INPUT_VERIFICATION_MIN_EVIDENCE="confirmed",
            INPUT_VERIFICATION_ALLOW_MAINTAINER_CONFIRMED="true",
        )
        self.assertEqual(
            vg_conf_only["verification-evidence-basis"],
            "v=differential_receipts;block=maintainer_confirmed_only",
        )
        vg_target = self.run_mode(
            "verification-gate", self.stub_document("verification-gate", findings=True, verdict="block"), 1,
            INPUT_VERIFICATION_MIN_EVIDENCE="target",
        )
        self.assertEqual(
            vg_target["verification-evidence-basis"],
            "v=target_or_differential_receipts;block=verified_only",
        )
        if sys.version_info >= (3, 11):
            policy = self.workspace / "vettalon.policy.toml"
            policy.write_text(
                'schema_version = 1\n[scan]\nfail_on = "none"\nallow_maintainer_confirmed = true\n',
                encoding="utf-8",
            )
            scan_pol_doc, scan_pol_audit = self.ast_scan_pair(findings=True, total_units=0, evaluated=0)
            scan_pol_out = self.run_mode(
                "scan", scan_pol_doc, 0, INPUT_POLICY=policy.name,
                STUB_HELP="    --policy <PATH>", STUB_AUDIT=json.dumps(scan_pol_audit),
            )
            self.assertEqual(scan_pol_out["verification-evidence-basis"], "policy_defined")
            vg_pol_out = self.run_mode(
                "verification-gate", self.stub_document("verification-gate", findings=True, verdict="block"), 1,
                INPUT_POLICY=policy.name, STUB_HELP="    --policy <PATH>",
            )
            self.assertEqual(vg_pol_out["verification-evidence-basis"], "policy_defined")

        # Unavailable baseline renders both N/V/U and evidence policy as unavailable.
        summary_unavail = self.root / "summary-unavail.md"
        res_u = self.run_action(
            "--finish", RUN_CODE="2", RUN_REASON="report-missing", RUN_OUTCOME="success",
            UPLOAD_OUTCOME="skipped", GITHUB_STEP_SUMMARY=str(summary_unavail),
            SUMMARY_MODE="deps-check", SUMMARY_AST_SLICE_MODE="off", SUMMARY_TESTED_SHA=self.sha,
            SUMMARY_EVIDENCE_BASIS="unavailable",
        )
        self.assertEqual(res_u.returncode, 2)
        md_u = summary_unavail.read_text(encoding="utf-8")
        self.assertIn("| VerifiedGate (`N = V + U`) | `unavailable` |", md_u)
        self.assertIn(
            "| VerifiedGate Evidence & Blocking Policy | `unavailable` (`static_ast_evidence` excluded from `V`) |",
            md_u,
        )

        summary_zero = self.root / "summary-zero.md"
        res_z = self.run_action(
            "--finish", RUN_CODE="0", RUN_REASON="passed", RUN_OUTCOME="success",
            UPLOAD_OUTCOME="skipped", GITHUB_STEP_SUMMARY=str(summary_zero),
            SUMMARY_MODE="scan", SUMMARY_AST_SLICE_MODE="shadow", SUMMARY_TESTED_SHA=self.sha,
            SUMMARY_VERIFICATION_TOTAL="0", SUMMARY_VERIFICATION_BACKED="0",
            SUMMARY_VERIFICATION_UNVERIFIED="0",
        )
        self.assertEqual(res_z.returncode, 0)
        md_z = summary_zero.read_text(encoding="utf-8")
        self.assertIn("N=0, V=0, U=0", md_z)
        self.assertIn("N/A", md_z)

        # Unwritable GITHUB_STEP_SUMMARY emits warning without changing primary verdict.
        unwritable = self.root / "missing-summary-dir" / "summary.md"
        res_w = self.run_action(
            "--finish", RUN_CODE="1", RUN_REASON="threshold-blocked", RUN_OUTCOME="success",
            UPLOAD_OUTCOME="skipped", GITHUB_STEP_SUMMARY=str(unwritable),
            SUMMARY_MODE="scan", SUMMARY_AST_SLICE_MODE="off", SUMMARY_TESTED_SHA=self.sha,
        )
        self.assertEqual(res_w.returncode, 1)
        self.assertEqual(self.get_outputs(), {"exit-code": "1", "exit-reason": "threshold-blocked"})
        self.assertIn("::warning::Could not write the Vettalon job summary.", res_w.stdout)

    def test_org_policy_remains_fail_closed_with_ast_slice_enabled(self):
        policy = self.workspace / "org.toml"
        policy.write_text("version = 1", encoding="utf-8")
        res = self.run_action(
            "--preflight", INPUT_MODE="scan", INPUT_AST_SLICE_MODE="shadow",
            INPUT_ORG_POLICY=policy.name,
        )
        self.assertEqual(res.returncode, 2)
        self.assertEqual(self.get_outputs()["exit-reason"], "org-policy-unavailable")
        self.assertEqual(self.calls(), [])

    def test_per_finding_verification_gate_completeness_and_reconciliation(self):
        full_help = "      --ast-slice\n      --ast-slice-strict\n"
        # Both scan and verification-gate must reject all-missing, partial-missing,
        # and positive V without valid non-static trust_tier (R2-H1).
        for mode in ("scan", "verification-gate"):
            with self.subTest(mode=mode, case="all-missing"):
                if mode == "scan":
                    doc, audit = self.ast_scan_pair(findings=True, total_units=0, evaluated=0)
                    del doc["runs"][0]["results"][0]["properties"]["vettalon"]
                    doc["runs"][0]["properties"]["vettalon"]["verification_gate"].update(
                        verified_backed_count=1, unverified_denominator=0,
                    )
                    out = self.run_mode(
                        "scan", doc, 0, INPUT_FAIL_ON="none", INPUT_UPLOAD_SARIF="true",
                        STUB_VERSION="vettalon 0.15.0", STUB_AUDIT=json.dumps(audit),
                    )
                else:
                    doc = self.stub_document("verification-gate", findings=True, verdict="block")
                    del doc["runs"][0]["results"][0]["properties"]["vettalon"]
                    out = self.run_mode("verification-gate", doc, 1, INPUT_UPLOAD_SARIF="true")
                self.assert_conflict(out, 0 if mode == "scan" else 1)
                self.assertNotIn("verification-verified-backed", out)

            with self.subTest(mode=mode, case="partial-missing"):
                if mode == "scan":
                    doc, audit = self.ast_scan_pair(findings=True, total_units=0, evaluated=0)
                    second = json.loads(json.dumps(doc["runs"][0]["results"][0]))
                    second["partialFingerprints"]["vettalonRootCause/v1"] = "fp-2"
                    del second["properties"]["vettalon"]
                    doc["runs"][0]["results"].append(second)
                    doc["runs"][0]["properties"]["vettalon"]["verification_gate"].update(
                        total_active_findings=2, verified_backed_count=0, unverified_denominator=2,
                    )
                    f2 = json.loads(json.dumps(audit["findings"][0]))
                    f2["root_fingerprint"] = "fp-2"
                    audit["findings"].append(f2)
                    audit["summary"]["total_findings"] = 2
                    audit["summary"]["by_severity"]["high"] = 2
                    out = self.run_mode(
                        "scan", doc, 0, INPUT_FAIL_ON="none", INPUT_UPLOAD_SARIF="true",
                        STUB_VERSION="vettalon 0.15.0", STUB_AUDIT=json.dumps(audit),
                    )
                else:
                    doc = self.stub_document("verification-gate", findings=True, verdict="block")
                    second = json.loads(json.dumps(doc["runs"][0]["results"][0]))
                    del second["properties"]["vettalon"]
                    doc["runs"][0]["results"].append(second)
                    doc["runs"][0]["properties"]["vettalon"]["verification_gate"].update(
                        total_active_findings=2, verified_backed_count=1, unverified_denominator=1,
                        maintainer_confirmed_count=1,
                    )
                    out = self.run_mode("verification-gate", doc, 1, INPUT_UPLOAD_SARIF="true")
                self.assert_conflict(out, 0 if mode == "scan" else 1)

            with self.subTest(mode=mode, case="positive-v-missing-trust-tier"):
                if mode == "scan":
                    doc, audit = self.ast_scan_pair(findings=True, total_units=0, evaluated=0)
                    doc["runs"][0]["results"][0]["properties"]["vettalon"] = {
                        "verified_backed": True, "maintainer_confirmed": False,
                    }
                    doc["runs"][0]["properties"]["vettalon"]["verification_gate"].update(
                        verified_backed_count=1, unverified_denominator=0,
                    )
                    out = self.run_mode(
                        "scan", doc, 0, INPUT_FAIL_ON="none", INPUT_UPLOAD_SARIF="true",
                        STUB_VERSION="vettalon 0.15.0", STUB_AUDIT=json.dumps(audit),
                    )
                else:
                    doc = self.stub_document("verification-gate", findings=True, verdict="block")
                    del doc["runs"][0]["results"][0]["properties"]["vettalon"]["trust_tier"]
                    out = self.run_mode("verification-gate", doc, 1, INPUT_UPLOAD_SARIF="true")
                self.assert_conflict(out, 0 if mode == "scan" else 1)

            with self.subTest(mode=mode, case="genuine-n-zero"):
                if mode == "scan":
                    doc, audit = self.ast_scan_pair(findings=False, total_units=0, evaluated=0)
                    out = self.run_mode(
                        "scan", doc, 0, INPUT_FAIL_ON="none", STUB_VERSION="vettalon 0.15.0",
                        STUB_AUDIT=json.dumps(audit),
                    )
                else:
                    doc = self.stub_document("verification-gate", findings=False, verdict="pass")
                    out = self.run_mode("verification-gate", doc, 0)
                self.assertEqual(out["exit-code"], "0")
                self.assertEqual(out["verification-total-active"], "0")
                self.assertEqual(out["verification-verified-backed"], "0")
                self.assertEqual(out["verification-unverified-denominator"], "0")

        # Maintainer-confirmed finding without execution receipt stays distinct from V (N=2, V=1, U=1, confirmed=1).
        doc, audit = self.ast_scan_pair(
            findings=True, total_units=2, evaluated=2,
            by_finding={
                "semgrep-fixture-1": {"evidence_kind": "static_ast_evidence", "status": "evaluated"},
                "semgrep-fixture-2": {"evidence_kind": "static_ast_evidence", "status": "evaluated"},
            },
        )
        doc["runs"][0]["results"][0]["properties"]["vettalon"] = {
            "verified_backed": False, "maintainer_confirmed": True, "trust_tier": "maintainer_confirmed",
        }
        second = json.loads(json.dumps(doc["runs"][0]["results"][0]))
        second["partialFingerprints"]["vettalonRootCause/v1"] = "fp-diff"
        second["properties"]["vettalon"] = {
            "verified_backed": True, "maintainer_confirmed": False, "trust_tier": "differential_verified",
        }
        doc["runs"][0]["results"].append(second)
        doc["runs"][0]["properties"]["vettalon"]["verification_gate"].update(
            total_active_findings=2, verified_backed_count=1, unverified_denominator=1,
            maintainer_confirmed_count=1,
        )
        f2 = json.loads(json.dumps(audit["findings"][0]))
        f2["id"] = "semgrep-fixture-2"
        f2["root_fingerprint"] = "fp-diff"
        audit["findings"].append(f2)
        audit["summary"]["total_findings"] = 2
        audit["summary"]["by_severity"]["high"] = 2
        mixed = self.run_mode(
            "scan", doc, 0, INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit),
        )
        self.assertEqual(mixed["exit-code"], "0")
        self.assertEqual(mixed["verification-total-active"], "2")
        self.assertEqual(mixed["verification-verified-backed"], "1")
        self.assertEqual(mixed["verification-unverified-denominator"], "1")
        self.assertEqual(mixed["verification-maintainer-confirmed"], "1")

    def test_symlinked_project_root_omits_bounded_locations_in_diagnostics_and_summary(self):
        full_help = "      --ast-slice\n      --ast-slice-strict\n"
        real_parent = self.workspace / "real_parent_dir"
        real_sub = real_parent / "real_target_proj"
        real_sub.mkdir(parents=True)
        (real_sub / "target_app.ts").write_text("export const x = 1;\n", encoding="utf-8")
        (self.workspace / "proj_symlink").symlink_to(real_sub, target_is_directory=True)
        (self.workspace / "parent_symlink").symlink_to(real_parent, target_is_directory=True)

        doc, audit = self.ast_scan_pair(
            findings=True, total_units=1, evaluated=1,
            by_finding={"semgrep-fixture-1": {
                "evidence_kind": "static_ast_evidence",
                "status": "evaluated",
                "chain": [{"path": "target_app.ts", "line": 77}],
            }},
        )
        for label, input_path in (
            ("symlinked-root", "proj_symlink"),
            ("symlinked-parent", "parent_symlink/real_target_proj"),
        ):
            with self.subTest(label=label, input_path=input_path):
                out = self.run_mode(
                    "scan", doc, 0,
                    INPUT_PATH=input_path, INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow",
                    GITHUB_RUN_ID="sym88", GITHUB_RUN_ATTEMPT="1",
                    STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit),
                )
                self.assertEqual(out["exit-code"], "0")
                diag_text = Path(out["ast-slice-diagnostics-file"]).read_text(encoding="utf-8")
                diag_json = json.loads(diag_text)
                self.assertEqual(diag_json["bounded_locations"], [])
                self.assertNotIn("77", json.dumps(diag_json["bounded_locations"]))
                for forbidden in ("proj_symlink", "parent_symlink", "real_parent_dir",
                                  "real_target_proj", "target_app.ts"):
                    self.assertNotIn(forbidden, diag_text)

                summary_path = self.root / f"summary-{label}.md"
                fin = self.run_action(
                    "--finish", RUN_CODE="0", RUN_REASON="passed", RUN_OUTCOME="success",
                    UPLOAD_OUTCOME="skipped", GITHUB_STEP_SUMMARY=str(summary_path),
                    GITHUB_RUN_ID="sym88", GITHUB_RUN_ATTEMPT="1",
                    SUMMARY_MODE="scan", SUMMARY_AST_SLICE_MODE="shadow", SUMMARY_TESTED_SHA=self.sha,
                    SUMMARY_DIAGNOSTICS_FILE=out["ast-slice-diagnostics-file"],
                    SUMMARY_INVOCATION_ID=out["ast-slice-invocation-id"],
                    SUMMARY_EVIDENCE_BASIS=out["verification-evidence-basis"],
                    SUMMARY_VERIFICATION_TOTAL=out["verification-total-active"],
                    SUMMARY_VERIFICATION_BACKED=out["verification-verified-backed"],
                    SUMMARY_VERIFICATION_UNVERIFIED=out["verification-unverified-denominator"],
                )
                self.assertEqual(fin.returncode, 0)
                md = summary_path.read_text(encoding="utf-8")
                self.assertNotIn("AST Slice Location", md)
                for forbidden in ("proj_symlink", "parent_symlink", "real_parent_dir",
                                  "real_target_proj", "target_app.ts", "`77`"):
                    self.assertNotIn(forbidden, md)

        # R3-M4: deterministic test when invocation_id legitimately contains "77".
        import sarif_report as sr
        with patch.object(sr.secrets, "token_hex", return_value="0077aabbccddeeff"):
            det_path, det_id = sr.write_ast_diagnostics(
                str(self.root),
                mode="scan",
                ast_slice_mode="shadow",
                tested_sha=self.sha,
                raw_exit_code=0,
                effective_exit_code=0,
                exit_reason="passed",
                gate_counts=None,
                evidence_basis="unavailable",
                ast_summary={"total_units": 1, "evaluated": 1, "skipped": 0, "incomplete": 0, "incomplete_reasons": {}},
                bounded_locations=[],
            )
        self.assertEqual(det_id, "0077aabbccddeeff")
        det_json = json.loads(Path(det_path).read_text(encoding="utf-8"))
        self.assertEqual(det_json["invocation_id"], "0077aabbccddeeff")
        self.assertEqual(det_json["bounded_locations"], [])
        self.assertNotIn("77", json.dumps(det_json["bounded_locations"]))

    def test_sarif_file_and_scan_path_boundaries_fail_closed(self):
        outside_root = tempfile.TemporaryDirectory()
        self.addCleanup(outside_root.cleanup)
        outside = Path(outside_root.name).resolve()
        outside_dir = outside / "escape-dir"
        outside_dir.mkdir()
        (self.workspace / "escape-dir-link").symlink_to(outside_dir, target_is_directory=True)
        (self.workspace / "escape-file-link.sarif").symlink_to(outside_dir / "target.sarif")

        # H-01: sarif-file must stay within GITHUB_WORKSPACE or RUNNER_TEMP.
        for bad_sarif in (
            "../../outside/evil.sarif",
            str(outside_dir / "evil.sarif"),
            "escape-dir-link/evil.sarif",
            "escape-file-link.sarif",
            self.project.name,
            "",
            "bad\nline.sarif",
        ):
            with self.subTest(bad_sarif=bad_sarif):
                res = self.run_action("--preflight", INPUT_MODE="scan", INPUT_SARIF_FILE=bad_sarif)
                self.assertEqual(res.returncode, 2)
                self.assertEqual(self.get_outputs()["exit-reason"], "invalid-input")
                self.assertEqual(self.calls(), [])
        for good_sarif in ("vettalon.sarif", str(self.root / "in-runner-temp.sarif")):
            with self.subTest(good_sarif=good_sarif):
                res = self.run_action("--preflight", INPUT_MODE="scan", INPUT_SARIF_FILE=good_sarif)
                self.assertEqual(res.returncode, 0, res.stderr)

        # H-01: scan mode path must resolve inside GITHUB_WORKSPACE.
        for bad_path in (str(outside_dir), "../outside", "escape-dir-link"):
            with self.subTest(bad_path=bad_path):
                res = self.run_action("--preflight", INPUT_MODE="scan", INPUT_PATH=bad_path)
                self.assertEqual(res.returncode, 2)
                self.assertEqual(self.get_outputs()["exit-reason"], "invalid-input")
                self.assertEqual(self.calls(), [])

    def test_gate_validation_flag_injection_and_install_scanners_boolean(self):
        # M-02 & R3-M3: reject leading '-', missing count, count>=0, verified-only:info, and invalid syntax.
        for bad_gate in (
            "--fail-on=none",
            "-v",
            "severity>=high -x",
            "severity>=high --profile=deep",
            "unknown_token count>0",
            "severity>=high",
            "severity>=high count>=0",
            "verified-only:info",
            "verified-only:med",
            "verified-only:informational",
            "verified-only:high count>0",
            "status= count>0",
            "status=refuted count>0",
        ):
            with self.subTest(bad_gate=bad_gate):
                res = self.run_action("--preflight", INPUT_MODE="scan", INPUT_GATES=bad_gate)
                self.assertEqual(res.returncode, 2)
                self.assertEqual(self.get_outputs()["exit-reason"], "invalid-input")
                self.assertEqual(self.calls(), [])
        # R3-M3 / R4: accept case-insensitive CLI aliases (sev>=, med, informational, needs-human, cross-family).
        for good_gate in (
            "sev>=high count>0",
            "sev>=med count>0",
            "severity>=informational count>0",
            "SEV>=MED count>0",
            "severity>=INFORMATIONAL count>0",
            "severity>=HIGH status=confirmed,needs-human cross-family count>=1",
            "severity>=critical status=confirmed,needs_human cross_family count>=1\nverified-only:high\n",
            "VERIFIED-ONLY",
            "verified-only:CRITICAL",
        ):
            with self.subTest(good_gate=good_gate):
                res_ok = self.run_action("--preflight", INPUT_MODE="scan", INPUT_GATES=good_gate)
                self.assertEqual(res_ok.returncode, 0, res_ok.stderr)

        # M-04: validate install-scanners strictly as boolean (case-insensitive).
        for bad_bool in ("yes", "1", "ture", " true ", ""):
            with self.subTest(bad_bool=bad_bool):
                res = self.run_action("--preflight", INPUT_MODE="scan", INPUT_INSTALL_SCANNERS=bad_bool)
                self.assertEqual(res.returncode, 2)
                self.assertEqual(self.get_outputs()["exit-reason"], "invalid-input")
                self.assertEqual(self.calls(), [])
        for good_bool in ("true", "false", "TRUE", "False"):
            with self.subTest(good_bool=good_bool):
                res = self.run_action("--preflight", INPUT_MODE="scan", INPUT_INSTALL_SCANNERS=good_bool)
                self.assertEqual(res.returncode, 0, res.stderr)

        # M-04 / Legal Wave H: README examples pinned to v1.3.0 SHA (no stale v1.1.0/v1.2.0 SHA or placeholder).
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("dea1fe4513501291bf5b511ce937c09a1abc9e0b", readme)
        self.assertNotIn("20a54ba4fe2d2af492fef501d7302566194159fa", readme)
        self.assertNotIn("<v1.3.0-commit-sha>", readme)
        self.assertIn("9991193c0c88e2df47fee5d594795c824dd95f1d # v1.3.0", readme)
        self.assertIn("#redacted-job-summary--data-handling", readme)
        self.assertIn("[LICENSE](LICENSE) Sections 7–8", readme)

    def test_scan_custom_gate_zero_findings_and_verified_only_end_to_end(self):
        # R3-M1: 0 findings + configured custom gate claiming failed=true + raw 1 must fail closed (result-conflict).
        zero_doc = self.stub_document("scan", findings=False)
        zero_audit = self.scan_audit(zero_doc)
        zero_audit["summary"]["policy"] = [{"failed": True}]
        self.output.unlink(missing_ok=True)
        out_bad = self.run_mode(
            "scan", zero_doc, 1,
            INPUT_GATES="severity>=high count>0", INPUT_FAIL_ON="", INPUT_UPLOAD_SARIF="true",
            STUB_AUDIT=json.dumps(zero_audit),
        )
        self.assert_conflict(out_bad, 1)
        self.assertFalse(self.output.exists())

        # Valid 0 findings + configured custom gate failed=false + raw 0 passes (including med & informational aliases).
        zero_audit["summary"]["policy"] = [{"failed": False}, {"failed": False}]
        out_ok = self.run_mode(
            "scan", zero_doc, 0,
            INPUT_GATES="sev>=med count>0\nseverity>=informational count>0", INPUT_FAIL_ON="",
            STUB_AUDIT=json.dumps(zero_audit),
        )
        self.assertEqual(out_ok["exit-code"], "0")
        self.assertIn("--gate=sev>=med count>0", self.calls()[-1])
        self.assertIn("--gate=severity>=informational count>0", self.calls()[-1])

        # Valid needs_human finding (> 0 findings, 0 default by_severity) can still be blocked by custom gate.
        nh_doc = self.stub_document("scan", findings=True)
        nh_doc["runs"][0]["results"][0]["properties"]["vettalon.status"] = "needs_human"
        nh_audit = self.scan_audit(nh_doc)
        nh_audit["summary"]["by_severity"]["high"] = 0
        nh_audit["summary"]["needs_human_by_severity"] = {
            "info": 0, "low": 0, "medium": 0, "high": 1, "critical": 0,
        }
        nh_audit["summary"]["policy"] = [{"failed": True}]
        out_nh = self.run_mode(
            "scan", nh_doc, 1,
            INPUT_GATES="severity>=HIGH status=needs-human count>0", INPUT_FAIL_ON="",
            STUB_AUDIT=json.dumps(nh_audit),
        )
        self.assertEqual(out_nh["exit-code"], "1")
        self.assertEqual(out_nh["exit-reason"], "threshold-blocked")

        # R3-M2: standalone verified-only and mixed normal + verified-only (pass, block, incomplete) through run & finish.
        def make_verified_scan(gate_verdict, *, policy_entries=None, findings=True):
            doc, audit = self.ast_scan_pair(findings=findings, total_units=0, evaluated=0)
            gate = doc["runs"][0]["properties"]["vettalon"]["verification_gate"]
            gate["gate_verdict"] = gate_verdict
            if gate_verdict == "incomplete":
                gate["incomplete_reasons"] = ["receipt:missing"]
            elif findings and gate_verdict == "block":
                doc["runs"][0]["results"][0]["properties"]["vettalon"] = {
                    "verified_backed": True, "maintainer_confirmed": False, "trust_tier": "differential_verified",
                }
                gate.update(verified_backed_count=1, unverified_denominator=0)
            if policy_entries is not None:
                audit["summary"]["policy"] = policy_entries
            return doc, audit

        for label, gates_in, verdict_str, policy_entries, raw, exp_code, exp_reason in (
            ("standalone-pass", "verified-only:high", "pass", [], 0, 0, "passed"),
            ("standalone-block", "verified-only:high", "block", [], 1, 1, "threshold-blocked"),
            ("standalone-incomplete", "verified-only:high", "incomplete", [], 2, 2, "result-conflict"),
            ("mixed-pass", "severity>=critical count>0\nverified-only:high", "pass", [{"failed": False}], 0, 0, "passed"),
            ("mixed-normal-block", "severity>=high count>0\nverified-only:high", "pass", [{"failed": True}], 1, 1, "threshold-blocked"),
            ("mixed-verified-block", "severity>=critical count>0\nverified-only:high", "block", [{"failed": False}], 1, 1, "threshold-blocked"),
            ("mixed-incomplete", "severity>=critical count>0\nverified-only:high", "incomplete", [{"failed": False}], 2, 2, "result-conflict"),
        ):
            with self.subTest(case=label):
                doc, audit = make_verified_scan(verdict_str, policy_entries=policy_entries, findings=True)
                self.assertEqual(
                    self.run_action("--preflight", INPUT_MODE="scan", INPUT_GATES=gates_in).returncode, 0,
                )
                out = self.run_mode(
                    "scan", doc, raw,
                    INPUT_GATES=gates_in, INPUT_FAIL_ON="", INPUT_UPLOAD_SARIF="true",
                    STUB_VERSION="vettalon 0.15.0", STUB_AUDIT=json.dumps(audit),
                )
                self.assertEqual(out["exit-code"], str(exp_code))
                self.assertEqual(out["exit-reason"], exp_reason)
                self.assertEqual(out["verification-evidence-basis"], "policy_defined" if exp_code != 2 else "unavailable")
                if exp_code == 2:
                    self.assertNotIn("upload-file", out)
                    fin = self.run_action(
                        "--finish", RUN_CODE="2", RUN_REASON=exp_reason, RUN_OUTCOME="success",
                        UPLOAD_OUTCOME="skipped",
                    )
                else:
                    upload_path = out["upload-file"]
                    fin = self.run_action(
                        "--finish", RUN_CODE=str(exp_code), RUN_REASON=exp_reason, RUN_OUTCOME="success",
                        UPLOAD_OUTCOME="success", UPLOAD_FILE=upload_path,
                    )
                self.assertEqual(fin.returncode, exp_code)
                self.assertEqual(self.get_outputs()["exit-reason"], exp_reason)

    @unittest.skipUnless(sys.version_info >= (3, 11), "requires tomllib")
    def test_zero_findings_policy_cannot_block_scan_or_toolchain(self):
        # M-03: 0 active findings with unresolved policy threshold must reject raw exit 1.
        policy = self.workspace / "vettalon.policy.toml"
        policy.write_text("schema_version = 1\n", encoding="utf-8")
        common = {
            "INPUT_POLICY": policy.name,
            "STUB_HELP": "  -p, --policy <PATH>",
            "INPUT_UPLOAD_SARIF": "true",
        }
        for mode in ("scan", "toolchain"):
            with self.subTest(mode=mode):
                self.output.unlink(missing_ok=True)
                doc = self.stub_document(mode, findings=False)
                out = self.run_mode(mode, doc, 1, **common)
                self.assert_conflict(out, 1)
                self.assertFalse(self.output.exists())

    def test_install_vettalon_rejects_tar_slip_and_unexpected_members(self):
        # M-01: inspect tar members before extraction and reject unsafe archives.
        serve_dir = self.root / "release-assets"
        serve_dir.mkdir()
        script_bytes = b"#!/bin/sh\necho vettalon 0.15.0\n"

        class QuietHandler(SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, directory=str(serve_dir), **kwargs)

            def log_message(self, format, *args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)

        asset = "vettalon-linux-x64.tar.gz"
        tar_path = serve_dir / asset
        sha_path = serve_dir / f"{asset}.sha256"

        def write_archive(builder):
            with tarfile.open(tar_path, "w:gz") as tf:
                builder(tf)
            digest = hashlib.sha256(tar_path.read_bytes()).hexdigest()
            sha_path.write_text(f"{digest}  {asset}\n", encoding="utf-8")

        def add_regular(tf, name, data, mode=0o755):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = mode
            tf.addfile(info, io.BytesIO(data))

        def run_installer():
            gh_path = self.root / "gh-path"
            gh_path.unlink(missing_ok=True)
            return subprocess.run(
                [which("bash"), str(SCRIPTS / "install-vettalon.sh")],
                env={
                    **os.environ,
                    "RUNNER_OS": "Linux",
                    "RUNNER_ARCH": "X64",
                    "RUNNER_TEMP": str(self.root),
                    "GITHUB_PATH": str(gh_path),
                    "VETTALON_VERSION": "v0.15.0",
                    "VETTALON_INSTALL_METHOD": "release",
                    "VETTALON_DOWNLOAD_BASE": f"http://127.0.0.1:{port}",
                },
                capture_output=True, text=True,
            )

        # Valid release archive succeeds.
        write_archive(lambda tf: (
            add_regular(tf, "vettalon", script_bytes, 0o755),
            add_regular(tf, "LICENSE", b"Apache-2.0\n", 0o644),
            add_regular(tf, "README.md", b"# Vettalon\n", 0o644),
        ))
        ok = run_installer()
        self.assertEqual(ok.returncode, 0, ok.stderr)

        # Malicious tarballs must all fail closed before extraction.
        def build_symlink(tf):
            add_regular(tf, "vettalon", script_bytes, 0o755)
            sym = tarfile.TarInfo(name="LICENSE")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc/passwd"
            tf.addfile(sym)

        def build_hardlink(tf):
            add_regular(tf, "vettalon", script_bytes, 0o755)
            hl = tarfile.TarInfo(name="NOTICE")
            hl.type = tarfile.LNKTYPE
            hl.linkname = "vettalon"
            tf.addfile(hl)

        bad_cases = (
            ("parent-traversal", lambda tf: (
                add_regular(tf, "vettalon", script_bytes),
                add_regular(tf, "../escaped.txt", b"boom"),
            )),
            ("absolute-path", lambda tf: (
                add_regular(tf, "vettalon", script_bytes),
                add_regular(tf, "/tmp/abs-evil.txt", b"boom"),
            )),
            ("symlink-member", build_symlink),
            ("hardlink-member", build_hardlink),
            ("unexpected-member", lambda tf: (
                add_regular(tf, "vettalon", script_bytes),
                add_regular(tf, "payload.sh", b"#!/bin/sh\necho evil\n"),
            )),
        )
        for label, builder in bad_cases:
            with self.subTest(case=label):
                write_archive(builder)
                bad = run_installer()
                self.assertNotEqual(bad.returncode, 0, f"{label} should have been rejected")
                self.assertFalse((self.root / "escaped.txt").exists())

    def test_secret_redaction_in_upload_projection_and_failure_diagnostics(self):
        # Legal H1 & M4: deterministic secret redaction in uploaded SARIF messages and stderr failure logs.
        tokens = (
            "ghp_1234567890abcdef1234567890abcdef",
            "gho_1234567890abcdef1234567890abcdef",
            "ghu_1234567890abcdef1234567890abcdef",
            "ghs_1234567890abcdef1234567890abcdef",
            "github_pat_11AABBCCDD001122334455_abcdef0123456789",
            "sk-live-secret1234567890abcdef",
            "AKIAIOSFODNN7EXAMPLE",
            "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe",
            "xai-secretkey1234567890abcdef",
            "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "Bearer abc",
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
        )
        for token in tokens:
            with self.subTest(token=token[:16]):
                redacted = redact_secrets(f"leaked {token} in scan")
                self.assertNotIn(token, redacted)
                self.assertIn("[REDACTED]", redacted)
        for header_text, secret_val in (
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("authorization: Token xyz", "xyz"),
            ("Authorization: Bearer abc", "abc"),
        ):
            with self.subTest(header=header_text):
                redacted = redact_secrets(f"header {header_text}")
                self.assertNotIn(secret_val, redacted)
                self.assertIn("[REDACTED]", redacted)
        for assignment, secret_val in (
            ("password=SuperSecretValue123", "SuperSecretValue123"),
            ("Password=1", "=1"),
            ("passwd=ab", "=ab"),
            ("token: my_runtime_token_999", "my_runtime_token_999"),
            ("token=xy", "=xy"),
            ("API_KEY=z9", "=z9"),
            ("access_token=tk1", "tk1"),
            ("client_secret=cs2", "cs2"),
            ("private_key=pk3", "pk3"),
            ('secret="quoted_secret_val"', "quoted_secret_val"),
            ("api_key='single_quoted_key'", "single_quoted_key"),
        ):
            with self.subTest(assignment=assignment):
                redacted = redact_secrets(f"config {assignment} ok")
                self.assertNotIn(secret_val, redacted)
                self.assertIn("[REDACTED]", redacted)

        # Negative tests: valid rule IDs, paths, and normal prose must NOT be corrupted.
        benign = "Rule generic-api-key in src/auth/token.ts: Detected calls to child_process from argument"
        self.assertEqual(redact_secrets(benign), benign)

        # Upload projection redacts secrets in result/relatedLocation message text, markdown, and arguments,
        # preserves safe numeric/enum AST slice denominator (including filtered_out_by_ast_slice),
        # and strips private properties, snippets, and paths.
        full_help = "      --ast-slice\n      --ast-slice-strict\n"
        doc, audit = self.ast_scan_pair(
            findings=True, total_units=1, evaluated=1,
            by_finding={"semgrep-fixture-1": {
                "evidence_kind": "static_ast_evidence", "status": "evaluated",
                "chain": [{"path": "app.ts", "line": 3}],
            }},
        )
        doc["runs"][0]["properties"]["vettalon"]["ast_slice"]["filtered_out_by_ast_slice"] = 0
        audit["ast_slice"]["filtered_out_by_ast_slice"] = 0
        doc["runs"][0]["results"][0]["message"] = {
            "text": "Found token ghp_1234567890abcdef1234567890abcdef with api_key=TopSecret9999 in generic-api-key",
            "markdown": "Header `Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig` and AKIAIOSFODNN7EXAMPLE",
            "arguments": [
                "Authorization: Basic dXNlcjpwYXNz",
                "token=xy",
                "Bearer abc",
                "benign-arg",
            ],
        }
        doc["runs"][0]["results"][0]["relatedLocations"][0]["message"] = {
            "text": "See sk-live-secret1234567890abcdef",
            "arguments": ["authorization: Token xyz", "API_KEY=shortkey"],
        }
        doc["runs"][0]["results"][0]["properties"]["vettalon_ast_slice"]["chain"] = [
            {"path": "/private/host/secret.ts", "line": 3, "symbol": "exec"},
        ]
        doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["snippet"] = {
            "text": "const k = 'AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe';",
        }

        outputs = self.run_mode(
            "scan", doc, 0,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow", INPUT_UPLOAD_SARIF="true",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit),
        )
        self.assertEqual(outputs["exit-code"], "0")
        self.assertEqual(outputs["filtered-out-by-ast-slice"], "0")
        projected_text = Path(outputs["upload-file"]).read_text(encoding="utf-8")
        for leaked in (
            "ghp_1234567890abcdef1234567890abcdef",
            "TopSecret9999",
            "eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "AKIAIOSFODNN7EXAMPLE",
            "sk-live-secret1234567890abcdef",
            "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe",
            "dXNlcjpwYXNz",
            "token=xy",
            "Bearer abc",
            "Token xyz",
            "shortkey",
            "/private/host/secret.ts",
            "vettalon_ast_slice",
        ):
            self.assertNotIn(leaked, projected_text)
        projected_run = json.loads(projected_text)["runs"][0]
        self.assertEqual(projected_run["results"][0]["ruleId"], "ST005")
        self.assertIn("generic-api-key", projected_run["results"][0]["message"]["text"])
        self.assertIn("[REDACTED]", projected_run["results"][0]["message"]["text"])
        self.assertIn("[REDACTED]", projected_run["results"][0]["message"]["markdown"])
        self.assertEqual(projected_run["results"][0]["message"]["arguments"][-1], "benign-arg")
        self.assertIn("[REDACTED]", projected_run["results"][0]["message"]["arguments"][0])
        self.assertIn("[REDACTED]", projected_run["results"][0]["relatedLocations"][0]["message"]["arguments"][0])
        self.assertEqual(
            projected_run["properties"]["vettalon"]["ast_slice"],
            {
                "total_units": 1, "evaluated": 1, "skipped": 0, "incomplete": 0,
                "filtered_out_by_ast_slice": 0, "incomplete_reasons": {},
            },
        )

        # Non-zero numeric filtered_out_by_ast_slice from CLI is accurately preserved.
        doc_nz, audit_nz = self.ast_scan_pair(
            findings=True, total_units=1, evaluated=1,
            by_finding={"semgrep-fixture-1": {"evidence_kind": "static_ast_evidence", "status": "evaluated"}},
        )
        doc_nz["runs"][0]["properties"]["vettalon"]["ast_slice"]["filtered_out_by_ast_slice"] = 2
        audit_nz["ast_slice"]["filtered_out_by_ast_slice"] = 2
        out_nz = self.run_mode(
            "scan", doc_nz, 0,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow", INPUT_UPLOAD_SARIF="true",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit_nz),
        )
        self.assertEqual(out_nz["filtered-out-by-ast-slice"], "2")
        proj_nz = json.loads(Path(out_nz["upload-file"]).read_text(encoding="utf-8"))["runs"][0]
        self.assertEqual(proj_nz["properties"]["vettalon"]["ast_slice"]["filtered_out_by_ast_slice"], 2)

        # Legal M4 & R6-H1: failure diagnostic excerpts printed to stderr must redact suspected secrets
        # including short tokens, Authorization headers, and full multiline PEM private key blocks.
        diag_log = (
            "error: auth failed with ghp_1234567890abcdef1234567890abcdef "
            "and Bearer abc and Authorization: Basic dXNlcjpwYXNz and api_key=xy\n"
            "error: bad key -----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEAPemBodyLineOne111111111111\n"
            "error: MIIEowIBAAKCAQEAPemBodyLineTwo222222222222\n"
            "-----END RSA PRIVATE KEY-----\n"
            "error: standalone pem below\n"
            "-----BEGIN PRIVATE KEY-----\n"
            "MIIEvQIBADANBgkqhkiG9w0BAQEFStandaloneBodyLine\n"
            "-----END PRIVATE KEY-----\n"
        )
        res_fail = self.run_action(INPUT_MODE="deps-check", STUB_EXIT="2", STUB_DIAGNOSTICS=diag_log)
        for leaked in (
            "ghp_1234567890abcdef1234567890abcdef",
            "Bearer abc",
            "dXNlcjpwYXNz",
            "api_key=xy",
            "BEGIN RSA PRIVATE KEY",
            "END RSA PRIVATE KEY",
            "PemBodyLineOne111111111111",
            "PemBodyLineTwo222222222222",
            "BEGIN PRIVATE KEY",
            "END PRIVATE KEY",
            "StandaloneBodyLine",
        ):
            self.assertNotIn(leaked, res_fail.stderr)
        self.assertIn("[REDACTED]", res_fail.stderr)

        # Legal M1/L5/M3 & R6-M2/L1: NOTICE, honest network/pre-install docs, and consistent filtered-out wording.
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        self.assertIn("Copyright 2026 Dudu Technology Ltd.", notice)
        self.assertIn("LGPL-2.1", notice)
        self.assertIn("MIT", notice)
        self.assertIn("NOT bundled", notice)
        action_text = (ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn("no network during the scan itself", action_text)
        self.assertIn("still installs the configured vettalon CLI version", action_text)
        self.assertIn("Uses the explicit numeric CLI summary value when present", action_text)
        readme_text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("always runs `scripts/install-vettalon.sh`", readme_text)
        self.assertIn("Uses the explicit numeric CLI summary value when present", readme_text)

    def test_ast_slice_summary_bounds_and_incomplete_reason_sum_fail_closed(self):
        # R6-M1: reject counts > MAX_AST_SLICE_COUNT and mismatched incomplete_reasons sums.
        full_help = "      --ast-slice\n      --ast-slice-strict\n"
        # Out-of-range total_units / evaluated (> 1_000_000) -> report-invalid, no upload.
        doc_big, audit_big = self.ast_scan_pair(
            findings=True, total_units=1_000_001, evaluated=1_000_001,
            by_finding={"semgrep-fixture-1": {"evidence_kind": "static_ast_evidence", "status": "evaluated"}},
        )
        out_big = self.run_mode(
            "scan", doc_big, 0,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow", INPUT_UPLOAD_SARIF="true",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit_big),
        )
        self.assertEqual(out_big["exit-code"], "2")
        self.assertEqual(out_big["exit-reason"], "report-invalid")
        self.assertNotIn("upload-file", out_big)

        # Out-of-range filtered_out_by_ast_slice (> 1_000_000) -> report-invalid, no upload.
        doc_filt, audit_filt = self.ast_scan_pair(
            findings=True, total_units=1, evaluated=1,
            by_finding={"semgrep-fixture-1": {"evidence_kind": "static_ast_evidence", "status": "evaluated"}},
        )
        doc_filt["runs"][0]["properties"]["vettalon"]["ast_slice"]["filtered_out_by_ast_slice"] = 1_000_001
        audit_filt["ast_slice"]["filtered_out_by_ast_slice"] = 1_000_001
        out_filt = self.run_mode(
            "scan", doc_filt, 0,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow", INPUT_UPLOAD_SARIF="true",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit_filt),
        )
        self.assertEqual(out_filt["exit-code"], "2")
        self.assertEqual(out_filt["exit-reason"], "report-invalid")
        self.assertNotIn("upload-file", out_filt)

        # Mismatched incomplete_reasons sums (under-counted, over-counted, and collapsed-unknown mismatch).
        for label, incomplete_cnt, reasons_map in (
            ("under-counted", 2, {"parse_error": 1}),
            ("over-counted", 1, {"parse_error": 2}),
            ("unknown-collapsed-under", 3, {"custom_a": 1, "custom_b": 1}),
        ):
            with self.subTest(case=label):
                doc_mm, audit_mm = self.ast_scan_pair(
                    findings=True, total_units=incomplete_cnt, evaluated=0, incomplete=incomplete_cnt,
                    incomplete_reasons=reasons_map,
                    by_finding={"semgrep-fixture-1": {"evidence_kind": "static_ast_evidence", "status": "incomplete"}},
                )
                out_mm = self.run_mode(
                    "scan", doc_mm, 0,
                    INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow", INPUT_UPLOAD_SARIF="true",
                    STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit_mm),
                )
                self.assert_conflict(out_mm, 0)
                self.assertNotIn("upload-file", out_mm)

        # Matching collapsed unknown reasons (1 + 1 == 2) succeeds cleanly in shadow mode.
        doc_ok, audit_ok = self.ast_scan_pair(
            findings=True, total_units=2, evaluated=0, incomplete=2,
            incomplete_reasons={"custom_a": 1, "custom_b": 1},
            by_finding={"semgrep-fixture-1": {"evidence_kind": "static_ast_evidence", "status": "incomplete"}},
        )
        out_ok = self.run_mode(
            "scan", doc_ok, 0,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="shadow", INPUT_UPLOAD_SARIF="true",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit_ok),
        )
        self.assertEqual(out_ok["exit-code"], "0")
        proj_ok = json.loads(Path(out_ok["upload-file"]).read_text(encoding="utf-8"))["runs"][0]
        self.assertEqual(
            proj_ok["properties"]["vettalon"]["ast_slice"]["incomplete_reasons"],
            {"unknown_reason": 2},
        )

    def test_ast_slice_scanner_incomplete_and_out_of_scope_cwe_contracts(self):
        full_help = "      --ast-slice\n      --ast-slice-strict\n"

        # (1) Scanner parse error with 0 findings and raw exit 0 (e.g. semgrep syntax error
        # under --fail-on none) must fail closed as result-conflict with upload banned.
        doc_inc0, audit_inc0 = self.ast_scan_pair(
            findings=False, total_units=0, evaluated=0, skipped=0, incomplete=0,
            by_finding={}, run_incomplete=True,
        )
        doc_inc0["runs"][0]["properties"]["vettalon.incomplete_reason"] = "units_failed"
        audit_inc0["incomplete_reason"] = "units_failed"
        out_inc0 = self.run_mode(
            "scan", doc_inc0, 0,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="strict", INPUT_UPLOAD_SARIF="true",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit_inc0),
        )
        self.assert_conflict(out_inc0, 0)
        diag_inc0 = json.loads(Path(out_inc0["ast-slice-diagnostics-file"]).read_text(encoding="utf-8"))
        self.assertEqual(diag_inc0["effective_exit_code"], 2)
        self.assertEqual(diag_inc0["exit_reason"], "result-conflict")

        # (2) Simultaneous scanner incomplete (run_status=incomplete) + strict AST parse_error
        # with CLI raw exit 2 preserves ast-slice-syntax-error, omits untrusted gate counts,
        # and strictly forbids SARIF upload.
        doc_both, audit_both = self.ast_scan_pair(
            findings=True, total_units=1, evaluated=0, incomplete=1,
            incomplete_reasons={"parse_error": 1},
            by_finding={"semgrep-fixture-1": {
                "evidence_kind": "static_ast_evidence", "status": "incomplete", "reason": "parse_error",
            }},
            run_incomplete=True,
        )
        doc_both["runs"][0]["properties"]["vettalon.incomplete_reason"] = "units_failed"
        audit_both["incomplete_reason"] = "units_failed"
        out_both = self.run_mode(
            "scan", doc_both, 2,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="strict", INPUT_UPLOAD_SARIF="true",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit_both),
        )
        self.assertEqual(out_both["exit-code"], "2")
        self.assertEqual(out_both["effective-exit-code"], "2")
        self.assertEqual(out_both["raw-exit-code"], "2")
        self.assertEqual(out_both["exit-reason"], "ast-slice-syntax-error")
        self.assertNotIn("upload-file", out_both)
        self.assertNotIn("verification-total-active", out_both)
        diag_both = json.loads(Path(out_both["ast-slice-diagnostics-file"]).read_text(encoding="utf-8"))
        self.assertIsNone(diag_both["verification_gate"])
        self.assertEqual(diag_both["exit_reason"], "ast-slice-syntax-error")
        self.assertEqual(diag_both["ast_slice_summary"]["incomplete_reasons"], {"parse_error": 1})

        # Same payload with raw exit 4 (AI unavailable) keeps result-conflict precedence,
        # and raw exit 0 contradiction still fails closed with result-conflict and no SARIF.
        out_ai4 = self.run_mode(
            "scan", doc_both, 4,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="strict", INPUT_UPLOAD_SARIF="true",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit_both),
        )
        self.assertEqual(out_ai4["exit-code"], "2")
        self.assertEqual(out_ai4["exit-reason"], "result-conflict")
        self.assertNotIn("upload-file", out_ai4)
        out_bad0 = self.run_mode(
            "scan", doc_both, 0,
            INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="strict", INPUT_UPLOAD_SARIF="true",
            STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit_both),
        )
        self.assert_conflict(out_bad0, 0)

        # (2b) Strict AST parse_error + raw exit 2 + verification_gate incomplete MUST still
        # resolve to result-conflict (never ast-slice-syntax-error), clear verification counts,
        # and forbid SARIF upload — exercising the `not gate_incomplete` guard directly.
        for run_inc in (False, True):
            with self.subTest(case="strict-parse-error-with-gate-incomplete", run_incomplete=run_inc):
                doc_gi, audit_gi = self.ast_scan_pair(
                    findings=True, total_units=1, evaluated=0, incomplete=1,
                    incomplete_reasons={"parse_error": 1},
                    by_finding={"semgrep-fixture-1": {
                        "evidence_kind": "static_ast_evidence", "status": "incomplete", "reason": "parse_error",
                    }},
                    run_incomplete=run_inc,
                )
                doc_gi["runs"][0]["properties"]["vettalon"]["verification_gate"].update({
                    "gate_verdict": "incomplete",
                    "incomplete_reasons": ["receipt:missing"],
                })
                if run_inc:
                    doc_gi["runs"][0]["properties"]["vettalon.incomplete_reason"] = "units_failed"
                    audit_gi["incomplete_reason"] = "units_failed"
                out_gi = self.run_mode(
                    "scan", doc_gi, 2,
                    INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE="strict", INPUT_UPLOAD_SARIF="TRUE",
                    STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit_gi),
                )
                self.assertEqual(out_gi["exit-code"], "2")
                self.assertEqual(out_gi["effective-exit-code"], "2")
                self.assertEqual(out_gi["raw-exit-code"], "2")
                self.assertEqual(out_gi["exit-reason"], "result-conflict")
                self.assertEqual(out_gi["verification-evidence-basis"], "unavailable")
                for count_key in (
                    "verification-total-active",
                    "verification-verified-backed",
                    "verification-unverified-denominator",
                    "verification-maintainer-confirmed",
                    "verification-rejected-receipts",
                ):
                    self.assertNotIn(count_key, out_gi)
                self.assertNotIn("upload-file", out_gi)
                self.assertFalse(list(self.root.glob("vettalon-upload-*")))
                diag_gi = json.loads(Path(out_gi["ast-slice-diagnostics-file"]).read_text(encoding="utf-8"))
                self.assertEqual(diag_gi["effective_exit_code"], 2)
                self.assertEqual(diag_gi["exit_reason"], "result-conflict")
                self.assertIsNone(diag_gi["verification_gate"])
                self.assertEqual(diag_gi["ast_slice_summary"]["incomplete_reasons"], {"parse_error": 1})
                fin_gi = self.run_action(
                    "--finish", RUN_CODE="2", RUN_REASON="result-conflict", RUN_OUTCOME="success",
                    UPLOAD_OUTCOME="skipped",
                )
                self.assertEqual(fin_gi.returncode, 2)
                self.assertEqual(self.get_outputs(), {"exit-code": "2", "exit-reason": "result-conflict"})

        # (3) Findings without CWE-77/78/22 metadata (vettalon bundled quick rules) report
        # skipped=1 (out_of_scope_cwe), pass in shadow/strict, and preserve N=1/V=0/U=1.
        doc_skip, audit_skip = self.ast_scan_pair(
            findings=True, total_units=1, evaluated=0, skipped=1, incomplete=0,
            by_finding={"semgrep-fixture-1": {
                "evidence_kind": "static_ast_evidence", "status": "skipped", "reason": "out_of_scope_cwe",
            }},
        )
        for ast_mode in ("shadow", "strict"):
            with self.subTest(ast_mode=ast_mode):
                out_skip = self.run_mode(
                    "scan", doc_skip, 0,
                    INPUT_FAIL_ON="none", INPUT_AST_SLICE_MODE=ast_mode, INPUT_UPLOAD_SARIF="true",
                    STUB_VERSION="vettalon 0.15.0", STUB_HELP=full_help, STUB_AUDIT=json.dumps(audit_skip),
                )
                self.assertEqual(out_skip["exit-code"], "0")
                self.assertEqual(out_skip["verification-total-active"], "1")
                self.assertEqual(out_skip["verification-verified-backed"], "0")
                self.assertEqual(out_skip["verification-unverified-denominator"], "1")
                proj_skip = json.loads(Path(out_skip["upload-file"]).read_text(encoding="utf-8"))["runs"][0]
                self.assertEqual(
                    proj_skip["properties"]["vettalon"]["ast_slice"],
                    {
                        "total_units": 1, "evaluated": 0, "skipped": 1, "incomplete": 0,
                        "filtered_out_by_ast_slice": 0, "incomplete_reasons": {},
                    },
                )

        # (4) Second-Time Rule structural YAML guard: verify each job (ast-slice-v015 and
        # trusted-upload) stages its own RUNNER_TEMP/GITHUB_PATH CWE-78 Semgrep adapter and
        # sets install-scanners: false on all 5 AST-matrix / strict-upload-skip action steps.
        workflow_path = ROOT / ".github" / "workflows" / "test.yml"
        try:
            import yaml  # type: ignore[import-not-found]
            workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
        except ImportError:
            ruby = which("ruby")
            self.assertIsNotNone(ruby, "YAML parser (PyYAML or ruby) required for workflow validation")
            parsed = subprocess.run(
                [ruby, "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load(File.read(ARGV.fetch(0))))",
                 str(workflow_path)],
                capture_output=True, text=True, check=True,
            )
            workflow = json.loads(parsed.stdout)

        jobs = workflow["jobs"]
        ast_job_steps = jobs["ast-slice-v015"]["steps"]
        ast_setup = [
            step for step in ast_job_steps
            if step.get("shell") == "bash" and "ci-ast-semgrep-bin" in step.get("run", "")
        ]
        self.assertEqual(len(ast_setup), 1, "ast-slice-v015 must stage ci-ast-semgrep-bin adapter")
        for token in ("RUNNER_TEMP", "GITHUB_PATH", "CWE-78: OS Command Injection"):
            self.assertIn(token, ast_setup[0]["run"])

        ast_steps_by_id = {step["id"]: step for step in ast_job_steps if "id" in step}
        for step_id in ("ast_off", "ast_shadow", "ast_strict_clean", "ast_strict_syntax"):
            step = ast_steps_by_id[step_id]
            self.assertEqual(step.get("uses"), "./")
            self.assertIn("install-scanners", step.get("with", {}))
            self.assertEqual(str(step["with"]["install-scanners"]).lower(), "false")

        trusted_steps = jobs["trusted-upload"]["steps"]
        trusted_setup = [
            step for step in trusted_steps
            if step.get("shell") == "bash" and "ci-ast-upload-semgrep-bin" in step.get("run", "")
        ]
        self.assertEqual(len(trusted_setup), 1, "trusted-upload must stage ci-ast-upload-semgrep-bin adapter")
        for token in ("RUNNER_TEMP", "GITHUB_PATH", "CWE-78: OS Command Injection"):
            self.assertIn(token, trusted_setup[0]["run"])

        trusted_by_id = {step["id"]: step for step in trusted_steps if "id" in step}
        strict_skip = trusted_by_id["strict_skip"]
        self.assertEqual(strict_skip.get("uses"), "./")
        self.assertEqual(strict_skip["with"].get("ast-slice-mode"), "strict")
        self.assertIn("install-scanners", strict_skip.get("with", {}))
        self.assertEqual(str(strict_skip["with"]["install-scanners"]).lower(), "false")


if __name__ == "__main__":
    unittest.main()
