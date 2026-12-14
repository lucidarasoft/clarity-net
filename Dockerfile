# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
# The ClarityNet image, ghcr.io/lucidarasoft/claritynet: the release's own wheel (the same file as on PyPI) on a
# small official Python. For Linux hosts, started with host networking and two capabilities (compose.yaml);
# docs/server.md is the guide. The release job (release.yml, "docker") downloads that wheel into dist/ first.
# Your own build: python -m build --wheel, then docker build -t claritynet .  (one claritynet wheel in dist/)
FROM python:3.14-alpine

ARG VERSION=""
LABEL org.opencontainers.image.title="ClarityNet" \
      org.opencontainers.image.description="See every device on your network and know which one is which." \
      org.opencontainers.image.source="https://github.com/lucidarasoft/clarity-net" \
      org.opencontainers.image.url="https://github.com/lucidarasoft/clarity-net/blob/main/docs/server.md" \
      org.opencontainers.image.vendor="LucidaraSoft" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"

# iputils ping: busybox's own ping has no -n, which system.ping uses. tzdata: TZ sets the time in logs and alerts.
# The wheel comes in through a bind mount, so it leaves no layer; the release build checks it is that release's
# version. pip goes last: nothing is installed while the container runs (a new version is a new image).
RUN --mount=type=bind,source=dist,target=/wheels \
    apk add --no-cache iputils-ping tzdata \
    && pip install --no-cache-dir --no-deps --no-index /wheels/claritynet-${VERSION:-*}-py3-none-any.whl \
    && { [ -z "$VERSION" ] || python -c "import sys, claritynet; sys.exit(claritynet.__version__ != sys.argv[1])" "$VERSION"; } \
    && pip uninstall -y pip \
    && mkdir -m 700 /data

# CLARITYNET_INSTALL: the updater never installs here and shows the Docker command instead (update.how).
# CLARITYNET_DATA: also for `docker exec ... claritynet --set-password`, which must use the same folder.
ENV CLARITYNET_INSTALL=docker \
    CLARITYNET_DATA=/data \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
VOLUME /data
EXPOSE 8765

# /healthz without curl. No proxy: a proxy set for alerts must not answer for this container. The port follows
# CLARITYNET_PORT and HTTPS follows CLARITYNET_TLS_CERT (set them with the variables, not with --port or --tls-cert).
# The certificate is for the server's name, not 127.0.0.1, so this one local check doesn't verify it.
HEALTHCHECK --interval=60s --timeout=10s --start-period=2m --retries=3 \
    CMD ["python", "-c", "import os, ssl, urllib.request as u; c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE; u.build_opener(u.ProxyHandler({}), u.HTTPSHandler(context=c)).open('%s://127.0.0.1:%s/healthz' % ('https' if os.environ.get('CLARITYNET_TLS_CERT') else 'http', os.environ.get('CLARITYNET_PORT') or 8765), timeout=8)"]

# Docker's stop sends SIGTERM to ClarityNet itself (PID 1): it saves and stops within a few seconds.
ENTRYPOINT ["claritynet"]
CMD ["--server", "--data", "/data"]
