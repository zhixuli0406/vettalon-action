#!/usr/bin/env python3
"""Validate toolchain SARIF and normalize artifact URIs for a Git checkout."""

import argparse
import json
import os
from pathlib import Path
import sys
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


def normalize_location(location, rewrite_uri):
    if not isinstance(location, dict):
        raise ValueError("invalid artifact location")
    uri = location.get("uri")
    if "uri" in location and not isinstance(uri, str):
        raise ValueError("invalid artifact URI")
    if location.pop("uriBaseId", None) is not None:
        # The toolchain emitter does not use custom URI bases. A relative URI
        # with an unknown base cannot be safely attributed to the project.
        location["uri"] = REDACTED_URI
    elif uri is not None:
        location["uri"] = rewrite_uri(uri)


def walk_locations(node, rewrite_uri, keys=("artifactLocation",)):
    """Visit artifact locations, including related locations and code flows."""
    if isinstance(node, dict):
        for key, child in node.items():
            if key in keys:
                normalize_location(child, rewrite_uri)
            elif key != "properties":
                walk_locations(child, rewrite_uri, keys)
    elif isinstance(node, list):
        for child in node:
            walk_locations(child, rewrite_uri, keys)


def object_array(value):
    return isinstance(value, list) and all(isinstance(item, dict) for item in value)


def normalize_location_array(locations, rewrite_uri):
    if not object_array(locations):
        raise ValueError("expected an array of SARIF artifact locations")
    for location in locations:
        normalize_location(location, rewrite_uri)


def normalize_run_metadata(run, driver, rewrite_uri):
    invocations = run.get("invocations", [])
    extensions = run["tool"].get("extensions", [])
    if not object_array(invocations) or not object_array(extensions):
        raise ValueError("expected arrays of SARIF invocations and tool extensions")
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


def normalize_report(doc, rewrite_uri, require_workspace):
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
        if not isinstance(driver, dict) or not isinstance(driver.get("name"), str):
            raise ValueError("expected a SARIF tool driver name")
        results = run.get("results", [])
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
        for artifact in artifacts:
            if "location" in artifact:
                normalize_location(artifact["location"], rewrite_uri)
        # All known locations are emitted without URI bases after normalization.
        run.pop("originalUriBaseIds", None)
        normalize_run_metadata(run, driver, rewrite_uri)
        walk_locations(run, rewrite_uri)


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True, type=Path)
    parser.add_argument("--project", required=True, type=Path)
    parser.add_argument("--require-workspace-uris", action="store_true")
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()

    try:
        workspace = args.workspace.resolve(strict=True)
        project = args.project.resolve(strict=True)
        home = Path.home().resolve()
        if not project.is_dir() or not is_relative_to(project, workspace):
            raise ValueError("project must be a directory within the workspace")
        with args.source.open(encoding="utf-8") as source:
            doc = json.load(source, parse_constant=reject_non_json_number)

        def rewrite_uri(uri):
            return normalized_uri(uri, project, workspace, home, args.require_workspace_uris)

        normalize_report(doc, rewrite_uri, args.require_workspace_uris)
        try:
            write_atomic(doc, args.destination)
        except (FileNotFoundError, NotADirectoryError):
            print("::error::SARIF output parent directory does not exist or is not a directory.", file=sys.stderr)
            return 2
    except (ValueError, OSError, RuntimeError):
        print("::error::Could not validate or write toolchain SARIF.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
