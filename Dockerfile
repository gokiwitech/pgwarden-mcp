# Build the application into a virtualenv at /app/.venv, then copy just that
# into a clean runtime image.
#
# NOTE: `.dockerignore` is load-bearing here. `ADD . /app` below runs *after*
# `uv sync` has created /app/.venv, so without `.venv/` being ignored a
# host-built virtualenv is copied straight over the one built for this image.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS builder
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy

# Disable Python downloads, because we want to use the system interpreter
# across both images. If using a managed Python version, it needs to be
# copied from the build image into the final image; see `standalone.Dockerfile`
# for an example.
ENV UV_PYTHON_DOWNLOADS=0

WORKDIR /app
RUN apt-get update \
  && apt-get install -y libpq-dev gcc \
  && rm -rf /var/lib/apt/lists/*
RUN --mount=type=cache,target=/root/.cache/uv \
  --mount=type=bind,source=uv.lock,target=uv.lock \
  --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
  uv sync --frozen --no-install-project --no-dev
ADD . /app
RUN --mount=type=cache,target=/root/.cache/uv \
  uv sync --frozen --no-dev


FROM python:3.12-slim-bookworm
# It is important to use the image that matches the builder, as the path to the
# Python executable must be the same, e.g., using `python:3.11-slim-bookworm`
# will fail.

RUN groupadd -r app && useradd -r -g app app

COPY --from=builder --chown=app:app /app /app

ENV PATH="/app/.venv/bin:$PATH"

ARG TARGETPLATFORM
ARG BUILDPLATFORM
# These labels describe the image *this* repository publishes, so they name the
# fork. Upstream attribution lives in LICENSE and README.md, and is repeated in
# the org.opencontainers.image.base.name-style label below.
#
# The source/url labels name the GitHub repository (gokiwitech/pgwarden-mcp-kiwi);
# the Docker Hub repository published by
# .github/workflows/docker-build-dockerhub.yml is a separate name.
LABEL org.opencontainers.image.title="pgwarden-mcp"
LABEL org.opencontainers.image.description="pgwarden-mcp - policy-guarded Postgres MCP server - Multi-architecture container (${TARGETPLATFORM})"
LABEL org.opencontainers.image.source="https://github.com/gokiwitech/pgwarden-mcp-kiwi"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.vendor="Kiwi"
LABEL org.opencontainers.image.url="https://github.com/gokiwitech/pgwarden-mcp-kiwi"
# Upstream project this is a hard fork of (MIT).
LABEL org.opencontainers.image.documentation="https://github.com/crystaldba/postgres-mcp"

# Install runtime system dependencies.
#
# iputils-ping is required: docker-entrypoint.sh pings host.docker.internal and
# 172.17.0.1 to work out how to reach a database on the host.
#
# dnsutils and net-tools were inherited from upstream and are unused. This image
# is a policy boundary in front of production data, so interactive network
# tooling is dropped rather than shipped for convenience. Add it to a debug
# image if you need it, not to the one holding a database credential.
RUN apt-get update && apt-get install -y --no-install-recommends \
  libpq5 \
  iputils-ping \
  && rm -rf /var/lib/apt/lists/*

COPY docker-entrypoint.sh /app/
RUN chmod +x /app/docker-entrypoint.sh

USER app

# Expose the SSE port
EXPOSE 8000

# Run the pgwarden-mcp server.
#
# Without --config the guardrails are inactive and the server behaves like
# upstream: a single unrestricted database.
#   docker run -it --rm pgwarden-mcp postgres://user:pass@host:port/dbname
#
# With a policy, mount it read-only and point --config at it. The policy file is
# deliberately never baked into the image (see .dockerignore) - it names real
# hosts and can carry a mask salt. Keep credentials in the environment and
# reference them from the policy as ${VAR}:
#   docker run -it --rm \
#     -v /etc/pgwarden/policy.yaml:/etc/pgwarden/policy.yaml:ro \
#     -e PGWARDEN_MASK_SALT \
#     -e ANALYTICS_DB_URL \
#     pgwarden-mcp --config /etc/pgwarden/policy.yaml
ENTRYPOINT ["/app/docker-entrypoint.sh", "pgwarden-mcp"]
CMD []
