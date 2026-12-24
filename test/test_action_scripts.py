"""Tests for action input validation, audit execution, and SARIF path handling."""

import json
import re
import os
from pathlib import Path
from shutil import which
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
from sarif_report import ReportError, load_json, normalize_report, normalized_uri, write_atomic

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
                })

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
        self.assertEqual(args[args.index("--gate") + 1], "severity>=high count>0")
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
        run["results"][0]["properties"]["vettalon"] = {"receipt_rejections": gate["rejected_receipts"]}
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
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        release = changelog.split("## [1.2.0]", 1)[1].split("## [1.1.0]", 1)[0]
        self.assertIn("[Blocking Mode & Break-Glass Responsibility](README.md#", release)
        self.assertIn("[Evidence-Backed Filtering](README.md#", release)
        self.assertIn("indirect or consequential damages", release)
        self.assertIn("Unverified findings still require triage", release)


if __name__ == "__main__":
    unittest.main()
