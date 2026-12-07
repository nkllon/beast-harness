FROM python:3.12-slim-bookworm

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
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g @openai/codex \
    && npm cache clean --force \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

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
