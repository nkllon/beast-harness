"""Guards against floating versions and missing OCI labels in Dockerfile."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_dockerfile_pins_base_codex_uv_python_constraints_and_oci_labels() -> None:
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    # Exact Python patch tag (not floating python:3.13-slim-bookworm).
    assert re.search(r"^FROM python:3\.13\.\d+-slim-bookworm", text, re.MULTILINE)

    # Exact @openai/codex version pin.
    assert 'ARG CODEX_CLI_VERSION="' in text
    assert "@openai/codex@${CODEX_CLI_VERSION}" in text
    assert not re.search(r"npm install -g @openai/codex(?:\s|\\|$)", text)

    # Exact uv version pin.
    assert 'ARG UV_VERSION="' in text
    assert 'uv==${UV_VERSION}' in text

    # Python dependencies constrained by constraints-docker.txt.
    assert "COPY pyproject.toml README.md constraints-docker.txt ./" in text
    assert "-c /app/constraints-docker.txt" in text

    # OCI build labels present for image provenance parity.
    assert 'org.opencontainers.image.revision="${BEAST_HARNESS_IMAGE_REVISION}"' in text
    assert 'org.opencontainers.image.source="https://github.com/nkllon/beast-harness"' in text


def test_constraints_docker_has_exact_pins() -> None:
    lines = [
        line.strip()
        for line in (ROOT / "constraints-docker.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert len(lines) >= 20
    for line in lines:
        assert "==" in line, f"Expected exact == pin in constraints-docker.txt: {line!r}"
    joined = "\n".join(lines)
    assert "claude-agent-sdk==0.2.201" in joined
    assert "mcp==2.4.0" in joined
    assert "anthropic==2.24.0" in joined
    assert "google-antigravity==0.1.24" in joined
