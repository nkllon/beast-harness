# PRIVATE / INTERNAL DEPLOYMENT ONLY — DO NOT PUBLISH TO PUBLIC REGISTRIES.
# This image bundles proprietary third-party binaries and runtimes:
# - kiro-cli (AWS Content governed by the AWS Intellectual Property License)
# - 1Password CLI `op` (AgileBits proprietary binary)
# - google-antigravity and claude-agent-sdk bundled runtimes
# Redistribution outside internal private infrastructure is prohibited by vendor terms.
FROM python:3.13.18-slim-bookworm

ARG CODEX_CLI_VERSION="0.178.0"
ARG UV_VERSION="0.13.16"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_NO_CACHE=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bubblewrap \
        ca-certificates \
        curl \
        git \
        gnupg \
        ripgrep \
        unzip \
    && test -x /usr/bin/bwrap \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g "@openai/codex@${CODEX_CLI_VERSION}" \
    && npm cache clean --force \
    && ARCH="$(dpkg --print-architecture)" \
    && case "${ARCH}" in \
        amd64) ZIP_SHA="e52476700cba9202ac7469bdfb2648ecdbf3438ac85822010f77230139e74966"; BIN_SHA="301bd09f60ca5696a25bd2739ee6d86e924d51268041bb511d503c7f4e60b07b" ;; \
        arm64) ZIP_SHA="89abd60c17d5c614066c20e6abed816449eb018c5e0679ed63d57071c7bee85e"; BIN_SHA="5d5c03b7aed1537c23a4d4f58f379e59658b5eee8e7c6777e5859309590a2200" ;; \
        *) echo "Unsupported arch: ${ARCH}" >&2; exit 1 ;; \
       esac \
    && curl -fsSL "https://cache.agilebits.com/dist/1P/op2/pkg/v2.41.1/op_linux_${ARCH}_v2.41.1.zip" -o /tmp/op.zip \
    && echo "${ZIP_SHA}  /tmp/op.zip" | sha256sum -c - \
    && unzip -o /tmp/op.zip op -d /usr/local/bin \
    && echo "${BIN_SHA}  /usr/local/bin/op" | sha256sum -c - \
    && chmod 0755 /usr/local/bin/op \
    && rm -f /tmp/op.zip \
    && case "${ARCH}" in \
        amd64) KIRO_ARCH="x86_64"; KIRO_SHA="dcb4204a50cb0b643b3587667401fd00cc1e65b4940da750c1078a216a11f90a" ;; \
        arm64) KIRO_ARCH="aarch64"; KIRO_SHA="29649dc29eaed38248d974d180682a1b41b96b64fc2b09ba365bdd23a9cdaa67" ;; \
        *) echo "Unsupported arch: ${ARCH}" >&2; exit 1 ;; \
       esac \
    && curl -fsSL "https://prod.download.cli.kiro.dev/stable/3.8.2/kirocli-${KIRO_ARCH}-linux-musl.zip" -o /tmp/kirocli.zip \
    && echo "${KIRO_SHA}  /tmp/kirocli.zip" | sha256sum -c - \
    && mkdir -p /tmp/kirocli-extract \
    && unzip -q /tmp/kirocli.zip -d /tmp/kirocli-extract \
    && chmod +x /tmp/kirocli-extract/kirocli/install.sh \
    && KIRO_CLI_SKIP_SETUP=1 KIRO_CLI_NO_MODIFY_PATH=1 KIRO_CLI_INSTALL_GLOBAL=1 /tmp/kirocli-extract/kirocli/install.sh \
    && test -x /usr/local/bin/kiro-cli \
    && chmod 0755 /usr/local/bin/kiro-cli \
    && rm -rf /tmp/kirocli.zip /tmp/kirocli-extract \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir "uv==${UV_VERSION}"

WORKDIR /app
COPY pyproject.toml README.md constraints-docker.txt ./
COPY src ./src

RUN uv venv /app/.venv \
    && uv pip install --python /app/.venv/bin/python -c /app/constraints-docker.txt "/app[antigravity,claude,codex,kiro,mcp]"

RUN groupadd -g 10000 beast \
    && useradd -u 10000 -g 10000 -m -d /var/lib/beast-harness/home beast \
    && mkdir -p \
        /var/lib/beast-harness/home/.local/share \
        /var/lib/beast-harness/home/.config \
        /var/lib/beast-harness/home/.cache \
        /var/lib/beast-harness/worktrees \
    && chown -R 10000:10000 /var/lib/beast-harness

ARG BEAST_HARNESS_OTLP_ENDPOINT=""
ARG BEAST_HARNESS_OTLP_SERVICE_NAME="beast-harness-mcp"
# Build identity read by the operator reconcile (harness_reconcile) to compare the running
# image with the ModelOps deployment model. Build with:
#   --build-arg BEAST_HARNESS_IMAGE_REVISION=$(git rev-parse HEAD)
#   --build-arg BEAST_HARNESS_IMAGE_REFERENCE=eudorus-beast-harness-mcp:zane-<short sha>
# Left empty, the reconcile reports the image as unverifiable and the host runner decides.
ARG BEAST_HARNESS_IMAGE_REVISION=""
ARG BEAST_HARNESS_IMAGE_REFERENCE=""

LABEL org.opencontainers.image.title="beast-harness-mcp" \
      org.opencontainers.image.source="https://github.com/nkllon/beast-harness" \
      org.opencontainers.image.revision="${BEAST_HARNESS_IMAGE_REVISION}"

ENV HOME=/var/lib/beast-harness/home \
    XDG_DATA_HOME=/var/lib/beast-harness/home/.local/share \
    XDG_CONFIG_HOME=/var/lib/beast-harness/home/.config \
    XDG_CACHE_HOME=/var/lib/beast-harness/home/.cache \
    BEAST_HARNESS_DB=/var/lib/beast-harness/sessions.db \
    BEAST_HARNESS_WORKTREE_ROOT=/var/lib/beast-harness/worktrees \
    BEAST_HARNESS_OTLP_ENDPOINT="${BEAST_HARNESS_OTLP_ENDPOINT}" \
    BEAST_HARNESS_OTLP_SERVICE_NAME="${BEAST_HARNESS_OTLP_SERVICE_NAME}" \
    BEAST_HARNESS_IMAGE_REVISION="${BEAST_HARNESS_IMAGE_REVISION}" \
    BEAST_HARNESS_IMAGE_REFERENCE="${BEAST_HARNESS_IMAGE_REFERENCE}" \
    PATH="/app/.venv/bin:/usr/local/bin:/usr/bin:/bin"

USER 10000:10000
EXPOSE 8127

ENTRYPOINT ["/app/.venv/bin/beast-harness-mcp", "--transport", "streamable-http", "--host", "0.0.0.0", "--port", "8127"]
