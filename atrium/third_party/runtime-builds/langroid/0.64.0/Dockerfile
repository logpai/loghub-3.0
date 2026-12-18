FROM docker.io/library/python:3.12-slim@sha256:2c941e860699f878900b0edc2403613c234d4b32eda3cc9fa7036991a2a63c4a

ARG PIP_INDEX_URL=
ENV PIP_INDEX_URL=${PIP_INDEX_URL:-https://pypi.org/simple}

ENV LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TIKTOKEN_CACHE_DIR=/opt/tiktoken-cache

COPY requirements.lock /tmp/requirements.lock
RUN python -m pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock \
    && python -c "from importlib.metadata import version; assert version('langroid') == '0.64.0'" \
    && install -d -m 0755 /opt/tiktoken-cache \
    && python -c "import hashlib, pathlib, tiktoken; tiktoken.get_encoding('cl100k_base'); p=pathlib.Path('/opt/tiktoken-cache/9b5ad71b2ce5302211f9c61530b329a4922fc6a4'); assert hashlib.sha256(p.read_bytes()).hexdigest() == '223921b76ee99bde995b7ff738513eef100fb51d18c93597a113bcffe865b2a7'" \
    && chmod -R a-w /opt/tiktoken-cache \
    && rm /tmp/requirements.lock

USER 65532:65532

HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["python", "-c", "import langroid"]
CMD ["python", "-c", "import langroid, time; time.sleep(2147483647)"]
