"""Tests for action input validation, audit execution, and SARIF path handling."""

import json
import os
from pathlib import Path
from shutil import which
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import quote


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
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
        args = [
            sys.executable, str(SCRIPTS / "normalize-toolchain-sarif.py"),
            "--workspace", str(self.workspace), "--project", str(project or self.project),
        ]
        if strict:
            args.append("--require-workspace-uris")
        return subprocess.run(
            [*args, str(self.source), str(self.output)],
            env={**os.environ, "HOME": str(self.home)},
            capture_output=True,
            text=True,
        )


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
        self.assertIn("SARIF output parent directory does not exist", result.stderr)
        self.assertFalse(self.output.parent.exists())

    def test_atomic_replace_does_not_follow_destination_symlink(self):
        target = self.root / "original"
        target.write_text("existing", encoding="utf-8")
        self.output.symlink_to(target)
        self.assert_normalized_uri("AGENTS.md", "test%20project/AGENTS.md")
        self.assertFalse(self.output.is_symlink())
        self.assertEqual(target.read_text(encoding="utf-8"), "existing")


class RebaseSarifTests(ScriptTest):
    def rebase(self, project):
        result = subprocess.run(
            [sys.executable, str(SCRIPTS / "rebase-sarif.py"),
             str(self.source), str(project), str(self.workspace)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(self.source.read_text(encoding="utf-8"))

    def test_subdirectory_rebases_relative_locations_only(self):
        doc = sarif_document("path%20with%20spaces.py")
        run = doc["runs"][0]
        result = run["results"][0]
        absolute = "file:///example/absolute.py"
        result["relatedLocations"] = [physical_location(absolute)]
        result["fixes"] = [{"artifactChanges": [{"artifactLocation": {"uri": "fix.py"}}]}]
        self.source.write_text(json.dumps(doc), encoding="utf-8")
        run = self.rebase(self.project)["runs"][0]
        result = run["results"][0]
        expected = "test%20project/path%20with%20spaces.py"
        self.assertEqual(result["locations"], [physical_location(expected)])
        self.assertEqual(result["relatedLocations"], [physical_location(absolute)])
        self.assertEqual(run["artifacts"][0]["location"]["uri"], expected)
        self.assertEqual(
            result["fixes"][0]["artifactChanges"][0]["artifactLocation"]["uri"],
            "test%20project/fix.py",
        )

    def test_root_and_outside_leave_report_unchanged(self):
        doc = sarif_document()
        self.source.write_text(json.dumps(doc), encoding="utf-8")
        for path in (self.workspace, self.home):
            with self.subTest(path=path):
                self.assertEqual(self.rebase(path), doc)


class RunToolchainTests(ScriptTest):
    def setUp(self):
        super().setUp()
        self.argv_log = self.root / "argv.jsonl"
        self.github_output = self.root / "github-output"
        binary = self.root / "vettalon"
        binary.write_text(
            f"""#!{sys.executable}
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
elif args == ["toolchain", "audit", "--help"]:
    sys.exit(int(os.environ.get("STUB_HELP_EXIT", "0")))
else:
    assert args[:2] == ["toolchain", "audit"]
    destination = Path(args[args.index("--out") + 1])
    assert destination.parent.stat().st_mode & 0o777 == 0o700
    assert not destination.exists() and not destination.is_symlink()
    if os.environ.get("STUB_REPORT") == "symlink":
        destination.symlink_to(os.environ["STUB_SOURCE"])
    elif "STUB_REPORT" in os.environ:
        destination.write_text(os.environ["STUB_REPORT"], encoding="utf-8")
        destination.chmod(0o400)
    sys.exit(int(os.environ.get("STUB_EXIT", "0")))
""",
            encoding="utf-8",
        )
        binary.chmod(0o700)
        self.source.write_text(json.dumps(sarif_document()), encoding="utf-8")
        self.env = {
            **{key: value for key, value in os.environ.items() if not key.startswith("INPUT_")},
            "PATH": f"{self.root}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(self.home),
            "RUNNER_TEMP": str(self.root),
            "GITHUB_WORKSPACE": str(self.workspace),
            "GITHUB_OUTPUT": str(self.github_output),
            "INPUT_MODE": "toolchain",
            "INPUT_PATH": self.project.name,
            "INPUT_SARIF_FILE": str(self.output),
            "STUB_VERSION": "vettalon 0.10.0",
            "STUB_ARGV": str(self.argv_log),
            "STUB_SOURCE": str(self.source),
            "STUB_REPORT": self.source.read_text(encoding="utf-8"),
        }

    def run_script(self, *args, **overrides):
        self.argv_log.unlink(missing_ok=True)
        self.github_output.unlink(missing_ok=True)
        env = {**self.env, **overrides}
        if env.get("STUB_REPORT") is None:
            del env["STUB_REPORT"]
        return subprocess.run(
            [which("bash"), str(SCRIPTS / "run-toolchain.sh"), *args],
            env=env,
            cwd=self.home,
            capture_output=True,
            text=True,
        )

    def outputs(self):
        return dict(line.split("=", 1) for line in self.github_output.read_text().splitlines())

    def calls(self):
        return [json.loads(line) for line in self.argv_log.read_text().splitlines()]

    def test_preflight_refuses_invalid_inputs_before_cli(self):
        sibling = self.workspace.with_name("repo-external")
        sibling.mkdir()
        (self.workspace / "link").symlink_to(sibling, target_is_directory=True)
        cases = [
            ({"INPUT_MODE": mode}, "mode must") for mode in ("", "TOOLCHAIN", "unknown")
        ] + [
            ({"INPUT_MODE": "scan", key: value}, "mode: toolchain")
            for key, value in (
                ("INPUT_TOOLCHAIN_SCOPE", "all"), ("INPUT_TOOLCHAIN_AGENT", "claude"),
                ("INPUT_ALLOW_INCOMPLETE", "true"), ("INPUT_ALLOW_INCOMPLETE", "yes"),
            )
        ] + [
            ({"INPUT_TOOLCHAIN_SCOPE": "bogus"}, "toolchain-scope"),
            ({"INPUT_TOOLCHAIN_AGENT": "bogus"}, "toolchain-agent"),
            ({"INPUT_ALLOW_INCOMPLETE": "TRUE"}, "allow-incomplete"),
            ({"INPUT_PROFILE": "deep"}, "profile"),
            ({"INPUT_GATES": "# comment"}, "gates"),
            ({"INPUT_CONFIG": "config.toml"}, "config"),
            *[({"INPUT_UPLOAD_SARIF": value}, "upload-sarif") for value in ("", "yes", "fals")],
            ({"INPUT_TOOLCHAIN_SCOPE": "user"}, "upload-sarif"),
            ({"INPUT_TOOLCHAIN_SCOPE": "all", "INPUT_UPLOAD_SARIF": "TRUE"}, "upload-sarif"),
            ({"INPUT_PATH": "../repo-external"}, "GITHUB_WORKSPACE"),
            ({"INPUT_PATH": str(sibling)}, "GITHUB_WORKSPACE"),
            ({"INPUT_PATH": "link"}, "GITHUB_WORKSPACE"),
            ({"INPUT_PATH": ""}, "GITHUB_WORKSPACE"),
            ({"INPUT_SARIF_FILE": ""}, "sarif-file"),
            ({"INPUT_SARIF_FILE": "a\nb"}, "sarif-file"),
            ({"INPUT_SARIF_FILE": "a\rb"}, "sarif-file"),
        ]
        for overrides, message in cases:
            with self.subTest(overrides=overrides):
                result = self.run_script("--validate", **overrides)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertFalse(self.argv_log.exists())
                self.assertEqual(self.outputs(), {
                    "exit-code": "2", "sarif-file": "", "sarif-exists": "false",
                })

    def test_python_environment_is_validated_before_the_cli(self):
        for version in (None, (3, 7), (3, 8)):
            with self.subTest(version=version):
                path = self.root / "python3"
                path.unlink(missing_ok=True)
                if version is not None:
                    path.write_text(
                        f"#!{sys.executable}\nimport sys\n"
                        f"sys.version_info = {version!r}\n"
                        "if sys.argv[1] == '-c':\n"
                        "    sys.argv = sys.argv[2:]\n"
                        "    exec(sys.argv[0])\n",
                        encoding="utf-8",
                    )
                    path.chmod(0o700)
                result = self.run_script("--validate", PATH=str(self.root))
                if version == (3, 8):
                    self.assertEqual(result.returncode, 0, result.stderr)
                else:
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("requires Python 3.8 or newer", result.stderr)
                    self.assertEqual(self.outputs()["exit-code"], "2")
                self.assertFalse(self.argv_log.exists())

    def test_scan_defaults_leave_scan_inputs_to_existing_step(self):
        del self.env["INPUT_MODE"]
        result = self.run_script(
            "--validate", INPUT_PROFILE="deep", INPUT_CONFIG="model.toml",
            INPUT_GATES="count>0", INPUT_PATH="../elsewhere",
            INPUT_UPLOAD_SARIF="yes", PATH=str(self.root),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.argv_log.exists())

    def test_accepts_supported_scopes_agents_and_empty_profile(self):
        for agent in ("all", "claude", "codex", "cursor", "windsurf", "vscode", "gemini", "shared"):
            for scope in ("project", "user", "all"):
                with self.subTest(agent=agent, scope=scope):
                    result = self.run_script(
                        "--validate", INPUT_TOOLCHAIN_AGENT=agent, INPUT_TOOLCHAIN_SCOPE=scope,
                        INPUT_PROFILE="", INPUT_UPLOAD_SARIF="FaLsE",
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.argv_log.exists())

    def test_cli_version_and_help_are_required(self):
        cases = (
            {"STUB_VERSION": "vettalon 0.9.99"},
            {"STUB_VERSION": "vettalon 0.10.0-rc.1"},
            {"STUB_VERSION": "vettalon 0.10.1-01"},
            {"STUB_VERSION": "vettalon 0.010.0"},
            {"STUB_VERSION": "vettalon unknown"},
            {"STUB_HELP_EXIT": "1"},
            {"STUB_VERSION_EXIT": "1"},
        )
        for options in cases:
            with self.subTest(**options):
                result = self.run_script(**options)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("requires Vettalon 0.10.0", result.stderr)
                self.assertEqual(self.outputs(), {
                    "exit-code": "2", "sarif-file": "", "sarif-exists": "false",
                })
                self.assertIn(len(self.calls()), (1, 2))
                self.assertFalse(self.output.exists())

    def test_v_prefixed_and_newer_prerelease_cli_versions_are_supported(self):
        for version in ("vettalon v0.10.0", "vettalon 0.10.1-rc.1"):
            with self.subTest(version=version):
                result = self.run_script(STUB_VERSION=version)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.outputs()["exit-code"], "0")
                self.assertEqual(len(self.calls()), 3)

    def test_default_arguments_and_exit_codes_with_sarif(self):
        for code in ("0", "1", "2", "7"):
            with self.subTest(code=code):
                result = self.run_script(STUB_EXIT=code, RUNNER_TEMP=f"{self.root}/")
                self.assertEqual(result.returncode, 0, result.stderr)
                version, help_args, audit = self.calls()
                self.assertEqual(version, ["--version"])
                self.assertEqual(help_args, ["toolchain", "audit", "--help"])
                self.assertEqual(audit[:11], [
                    "toolchain", "audit", "--project", str(self.project), "--scope", "project",
                    "--agent", "all", "--format", "sarif", "--out",
                ])
                self.assertEqual(audit[12:], ["--fail-on", "high"])
                self.assertEqual(Path(audit[11]).name, "raw.sarif")
                self.assertNotIn("//", audit[11])
                self.assertFalse(Path(audit[11]).parent.exists())
                self.assertEqual(self.outputs(), {
                    "exit-code": code, "sarif-file": str(self.output), "sarif-exists": "true",
                })

    def test_options_are_forwarded_as_separate_arguments(self):
        result = self.run_script(
            INPUT_TOOLCHAIN_SCOPE="user", INPUT_TOOLCHAIN_AGENT="claude",
            INPUT_ALLOW_INCOMPLETE="true", INPUT_UPLOAD_SARIF="false", INPUT_FAIL_ON="",
            STUB_VERSION="vettalon 0.10.1+release",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        audit = self.calls()[-1]
        self.assertEqual(audit[4:8], ["--scope", "user", "--agent", "claude"])
        self.assertEqual(audit[12:], ["--allow-incomplete"])
        self.assertEqual(self.outputs()["exit-code"], "0")

    def test_strict_uri_policy_only_for_project_uploads(self):
        report = json.dumps(sarif_document("~/.claude/settings.json"))
        for upload, expected_uri in ((None, REDACTED), ("TrUe", REDACTED), ("FaLsE", "~/.claude/settings.json")):
            with self.subTest(upload=upload):
                overrides = {} if upload is None else {"INPUT_UPLOAD_SARIF": upload}
                result = self.run_script(STUB_REPORT=report, **overrides)
                self.assertEqual(result.returncode, 0, result.stderr)
                findings = json.loads(self.output.read_text(encoding="utf-8"))["runs"][0]["results"]
                self.assertEqual(findings[0]["locations"], [physical_location(expected_uri)])

    def test_empty_runs_are_rejected_but_empty_results_succeed(self):
        self.output.write_text("stale", encoding="utf-8")
        result = self.run_script(STUB_REPORT='{"version":"2.1.0","runs":[]}')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outputs(), {
            "exit-code": "2", "sarif-file": "", "sarif-exists": "false",
        })
        self.assertEqual(self.output.read_text(encoding="utf-8"), "stale")

        doc = sarif_document()
        doc["runs"][0]["results"] = []
        doc["runs"][0]["artifacts"] = []
        result = self.run_script(STUB_REPORT=json.dumps(doc))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outputs(), {
            "exit-code": "0", "sarif-file": str(self.output), "sarif-exists": "true",
        })
        self.assertEqual(json.loads(self.output.read_text(encoding="utf-8")), doc)

    def test_cleanup_failure_does_not_prevent_sarif_upload(self):
        rm = self.root / "rm"
        rm.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        rm.chmod(0o700)
        result = self.run_script(STUB_EXIT="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outputs(), {
            "exit-code": "1", "sarif-file": str(self.output), "sarif-exists": "true",
        })

    def test_missing_or_invalid_sarif_does_not_reuse_stale_report(self):
        for raw in (None, "", "invalid", "symlink"):
            for code in ("0", "1", "2", "7"):
                with self.subTest(raw=raw, code=code):
                    self.output.write_text("stale", encoding="utf-8")
                    result = self.run_script(STUB_REPORT=raw, STUB_EXIT=code)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(self.outputs(), {
                        "exit-code": code if code != "0" else "2",
                        "sarif-file": "",
                        "sarif-exists": "false",
                    })
                    self.assertFalse(Path(self.calls()[-1][11]).parent.exists())
                    self.assertEqual(self.output.read_text(encoding="utf-8"), "stale")


if __name__ == "__main__":
    unittest.main()
