FROM python:3.13-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_NO_CACHE=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        gnupg \
        ripgrep \
        unzip \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g @openai/codex \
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
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir uv

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src

RUN uv venv /app/.venv \
    && uv pip install --python /app/.venv/bin/python "/app[claude,codex,mcp]"

RUN groupadd -g 10000 beast \
    && useradd -u 10000 -g 10000 -m -d /var/lib/beast-harness/home beast \
    && mkdir -p /var/lib/beast-harness/home /var/lib/beast-harness/worktrees \
    && chown -R 10000:10000 /var/lib/beast-harness

ENV HOME=/var/lib/beast-harness/home \
    BEAST_HARNESS_DB=/var/lib/beast-harness/sessions.db \
    BEAST_HARNESS_WORKTREE_ROOT=/var/lib/beast-harness/worktrees \
    PATH="/app/.venv/bin:/usr/local/bin:/usr/bin:/bin"

USER 10000:10000
EXPOSE 8127

ENTRYPOINT ["/app/.venv/bin/beast-harness-mcp", "--transport", "streamable-http", "--host", "0.0.0.0", "--port", "8127"]
