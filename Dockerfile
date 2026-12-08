# =============================================================================
# MCP Stress Test - Multi-stage Docker Build
# =============================================================================
#
# Usage:
#   docker build -t mcp-stress-test .
#   docker run --rm mcp-stress-test stress run
#   docker run --rm mcp-stress-test scan compare -t read_file -s obfuscation
#
# With Ollama for LLM fuzzing:
#   docker run --rm --network host mcp-stress-test fuzz evasion -p "payload" --use-llm
#
# Persistent memory (checkpoints, stress reports, cache) across restarts:
#   docker run --rm -v mcp-stress-data:/var/lib/mcp-stress mcp-stress-test stress run
#
# =============================================================================

# -----------------------------------------------------------------------------
# Stage 0: Locked uv binary
# -----------------------------------------------------------------------------
FROM ghcr.io/astral-sh/uv:0.13.7@sha256:96f40d3904aad8d0bd010539001d36c8e2188b981e1334471a90c4a1d93bb490 AS uv

# -----------------------------------------------------------------------------
# Stage 1: Build
# -----------------------------------------------------------------------------
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS builder

COPY --from=uv /uv /bin/uv

WORKDIR /build

COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src/ src/

ENV UV_PROJECT_ENVIRONMENT=/opt/venv
RUN uv sync --locked --no-dev --no-editable

# -----------------------------------------------------------------------------
# Stage 2: Runtime
# -----------------------------------------------------------------------------
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS runtime

# Labels
LABEL org.opencontainers.image.title="MCP Stress Test"
LABEL org.opencontainers.image.description="Red team toolkit for stress-testing MCP security scanners"
LABEL org.opencontainers.image.source="https://github.com/mcp-tool-shop-org/mcp-stress-test"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.vendor="MCP Tool Shop"

# Create non-root user
RUN groupadd --gid 1000 mcp && \
    useradd --uid 1000 --gid mcp --shell /bin/bash --create-home mcp

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Persistent memory. A named volume mounted here keeps freeze/thaw
# checkpoints and stress reports after the container exits.
ENV MCP_STRESS_DATA=/var/lib/mcp-stress
RUN mkdir -p /var/lib/mcp-stress/checkpoints \
        /var/lib/mcp-stress/reports \
        /var/lib/mcp-stress/cache \
    && chown -R mcp:mcp /var/lib/mcp-stress
VOLUME ["/var/lib/mcp-stress"]

# Switch to non-root user
USER mcp

# Set environment
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD mcp-stress --version || exit 1

# Default entrypoint
ENTRYPOINT ["mcp-stress"]
CMD ["--help"]
