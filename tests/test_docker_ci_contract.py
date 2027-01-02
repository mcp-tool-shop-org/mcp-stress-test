"""Offline contract tests for Docker build context and CI coverage (insight 0e7e6442)."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_ci_workflow() -> dict:
    ci_yml = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    return yaml.safe_load(ci_yml.read_text(encoding="utf-8"))


def _dockerfile_python_minor() -> str:
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    match = re.search(r"^FROM\s+python:(\d+\.\d+)-slim@", dockerfile, re.MULTILINE)
    assert match is not None, "Expected pinned python:<major.minor>-slim@sha256 base image"
    return match.group(1)


def test_dockerignore_uses_allowlist_matching_dockerfile_copies() -> None:
    dockerignore = REPO_ROOT / ".dockerignore"
    assert dockerignore.is_file()

    lines = [
        line.strip()
        for line in dockerignore.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert lines[0] == "*"
    for required in ("!pyproject.toml", "!uv.lock", "!README.md", "!LICENSE", "!src/", "!src/**"):
        assert required in lines, f"Missing allowlist entry {required!r} in .dockerignore"
    assert "**/__pycache__" in lines
    assert "**/*.py[cod]" in lines


def test_ci_triggers_on_docker_files_and_tests_dockerfile_python_version() -> None:
    workflow = _load_ci_workflow()
    triggers = workflow.get("on") or workflow.get(True)
    push_paths = triggers["push"]["paths"]
    assert "Dockerfile" in push_paths
    assert ".dockerignore" in push_paths

    py_versions = [str(v) for v in workflow["jobs"]["test"]["strategy"]["matrix"]["python-version"]]
    dockerfile_py = _dockerfile_python_minor()
    assert dockerfile_py in py_versions, (
        f"Dockerfile runs Python {dockerfile_py}, missing from CI matrix {py_versions}"
    )


def test_ci_builds_and_smoke_tests_docker_image_without_pushing() -> None:
    workflow = _load_ci_workflow()
    docker_job = workflow["jobs"]["docker"]
    assert docker_job["permissions"] == {"contents": "read"}

    steps = docker_job["steps"]
    build_step = next(
        s for s in steps if str(s.get("uses", "")).startswith("docker/build-push-action@")
    )
    assert build_step["with"]["push"] is False
    assert build_step["with"]["load"] is True

    smoke_step = next(s for s in steps if s.get("name") == "Smoke-test container")
    run_script = smoke_step["run"]
    for snippet in (
        "--entrypoint python",
        "--entrypoint id",
        "--version",
        " info",
        "chain list",
        "stress run",
    ):
        assert snippet in run_script, f"Missing smoke-test check {snippet!r}"
