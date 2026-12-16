ARG PYTHON_IMAGE=docker.io/library/python:3.11.13-slim-bookworm@sha256:86adf8dbadc3d6e82ee5dd2c74bec2e1c2467cdad47886280501df722372d2e1
FROM ${PYTHON_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/app/.venv/bin:$PATH

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin oa
WORKDIR /app
COPY --from=ghcr.io/astral-sh/uv:0.9.30@sha256:538e0b39736e7feae937a65983e49d2ab75e1559d35041f9878b7b7e51de91e4 /uv /usr/local/bin/uv
COPY pyproject.toml uv.lock ./
ARG UV_HTTP_TIMEOUT=180
ARG UV_CONCURRENT_DOWNLOADS=4
ARG UV_DEFAULT_INDEX
ARG LOGHUB_PYPI_MIRROR
# Frozen uv locks include absolute wheel URLs. Keep every hash and version intact.
RUN if [ -n "$LOGHUB_PYPI_MIRROR" ]; then \
    sed -i -e "s|https://files.pythonhosted.org/packages/|https://$LOGHUB_PYPI_MIRROR/packages/|g" \
           -e "s|https://pypi.org/simple|https://$LOGHUB_PYPI_MIRROR/simple|g" uv.lock; fi
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev && chown -R oa:oa /app
USER oa
EXPOSE 8080
CMD ["uvicorn", "oa_integration_service.main:app", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"]
