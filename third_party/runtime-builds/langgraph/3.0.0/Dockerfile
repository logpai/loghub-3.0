FROM docker.io/library/python:3.12-slim@sha256:2c941e860699f878900b0edc2403613c234d4b32eda3cc9fa7036991a2a63c4a

ARG PIP_INDEX_URL=
ENV PIP_INDEX_URL=${PIP_INDEX_URL:-https://pypi.org/simple}

ENV LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY requirements.lock /tmp/requirements.lock
RUN python -m pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock \
    && python -c "from importlib.metadata import version; assert version('langgraph-checkpoint') == '3.0.0'" \
    && rm /tmp/requirements.lock

USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD ["python", "-c", "import langgraph.checkpoint"]
CMD ["python", "-c", "import langgraph.checkpoint, time; time.sleep(2147483647)"]
