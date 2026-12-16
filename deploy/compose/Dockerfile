ARG NODE_IMAGE=docker.io/library/node:20.19.4-bookworm-slim@sha256:6db5e436948af8f0244488a1f658c2c8e55a3ae51ca2e1686ed042be8f25f70a
ARG PYTHON_IMAGE=docker.io/library/python:3.11.13-slim-bookworm@sha256:86adf8dbadc3d6e82ee5dd2c74bec2e1c2467cdad47886280501df722372d2e1
ARG DOCKER_CLI_IMAGE=docker.io/library/docker:29.0.1-cli@sha256:f7d048590d889e00868920f658e807ecbc4ef662d51c9af67eb5534a447d58d6

FROM ${NODE_IMAGE} AS node-runtime
FROM ${DOCKER_CLI_IMAGE} AS docker-cli

FROM ${PYTHON_IMAGE} AS development

ARG PIP_INDEX_URL=
ENV PIP_INDEX_URL=${PIP_INDEX_URL:-https://pypi.org/simple}
ENV UV_DEFAULT_INDEX=${PIP_INDEX_URL:-https://pypi.org/simple}

ARG UV_VERSION=0.9.30
ARG YARN_VERSION=1.22.22
ARG KIND_VERSION=0.29.0
ARG KUBECTL_VERSION=1.33.2
ARG HELM_VERSION=3.18.3
ARG TARGETARCH

LABEL org.opencontainers.image.title="OA Platform development workspace" \
      org.opencontainers.image.description="Containerized toolchain for OA Platform Sprint 0 and later development" \
      org.opencontainers.image.source="OA_Composite_Platform_Specification_v1.1.md"

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

ARG APT_SOURCES_FILE=deploy/compose/debian.sources
COPY ${APT_SOURCES_FILE} /etc/apt/sources.list.d/debian.sources

RUN apt-get update \
    && apt-get install --no-install-recommends --yes \
        bash \
        build-essential \
        ca-certificates \
        curl \
        git \
        git-lfs \
        jq \
        less \
        libffi-dev \
        libjpeg62-turbo-dev \
        liblcms2-dev \
        libmariadb-dev \
        libmariadb-dev-compat \
        libpq-dev \
        libssl-dev \
        libwebp-dev \
        libxrender1 \
        libxml2-dev \
        libxslt1-dev \
        mariadb-client \
        netcat-openbsd \
        openssh-client \
        openssl \
        pkg-config \
        redis-tools \
        rsync \
        tini \
        vim-tiny \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

COPY --from=node-runtime /usr/local/bin/ /usr/local/bin/
COPY --from=node-runtime /usr/local/lib/node_modules/ /usr/local/lib/node_modules/
COPY --from=node-runtime /opt/yarn-v1.22.22/ /opt/yarn-v1.22.22/
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/ /usr/local/libexec/docker/cli-plugins/

RUN corepack prepare "yarn@${YARN_VERSION}" --activate \
    && python -m pip install --no-cache-dir "uv==${UV_VERSION}"

# Kubernetes development tools are pinned and checksum-verified for both
# architectures supported by Docker Desktop. They live only in the workspace
# image so the macOS host needs no additional language or cluster tooling.
RUN set -eux; \
    case "${TARGETARCH}" in \
      arm64) \
        kind_sha="03d45095dbd9cc1689f179a3e5e5da24b77c2d1b257d7645abf1b4174bebcf2a"; \
        kubectl_sha="54dc02c8365596eaa2b576fae4e3ac521db9130e26912385e1e431d156f8344d"; \
        helm_sha="3382ebdc6d6e027371551a63fc6e0a3073a1aec1061e346692932da61cfd8d24"; \
        ;; \
      amd64) \
        kind_sha="c72eda46430f065fb45c5f70e7c957cc9209402ef309294821978677c8fb3284"; \
        kubectl_sha="33d0cdec6967817468f0a4a90f537dfef394dcf815d91966ca651cc118393eea"; \
        helm_sha="6ec85f306dd8fe9eb05c61ba4593182b2afcfefb52f21add3fe043ebbdc48e39"; \
        ;; \
      *) echo "unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --retry 3 "https://kind.sigs.k8s.io/dl/v${KIND_VERSION}/kind-linux-${TARGETARCH}" -o /tmp/kind; \
    echo "${kind_sha}  /tmp/kind" | sha256sum -c -; \
    install -m 0755 /tmp/kind /usr/local/bin/kind; \
    curl -fsSL --retry 3 "https://dl.k8s.io/release/v${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl" -o /tmp/kubectl; \
    echo "${kubectl_sha}  /tmp/kubectl" | sha256sum -c -; \
    install -m 0755 /tmp/kubectl /usr/local/bin/kubectl; \
    curl -fsSL --retry 3 "https://get.helm.sh/helm-v${HELM_VERSION}-linux-${TARGETARCH}.tar.gz" -o /tmp/helm.tgz; \
    echo "${helm_sha}  /tmp/helm.tgz" | sha256sum -c -; \
    tar -xzf /tmp/helm.tgz -C /tmp; \
    install -m 0755 "/tmp/linux-${TARGETARCH}/helm" /usr/local/bin/helm; \
    rm -rf /tmp/kind /tmp/kubectl /tmp/helm.tgz "/tmp/linux-${TARGETARCH}"

RUN useradd --create-home --uid 1000 --shell /bin/bash frappe

COPY deploy/compose/dev-tools.lock /tmp/dev-tools.lock
RUN uv pip install --system --require-hashes --no-cache -r /tmp/dev-tools.lock \
    && rm /tmp/dev-tools.lock \
    && git lfs install --system --skip-repo

WORKDIR /workspace

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["sleep", "infinity"]
