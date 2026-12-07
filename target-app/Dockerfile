FROM python:3.11-alpine AS builder
# Builder-only build tools; Alpine package versions track the base image.
# hadolint ignore=DL3018
RUN apk add --no-cache bash g++
COPY ./requirements.txt /vampi/requirements.txt
WORKDIR /vampi
RUN pip install --no-cache-dir -r requirements.txt

# Build a fresh container, copying across files & compiled parts
FROM python:3.11-alpine
# Image metadata (OCI labels) so the artifact is traceable.
LABEL org.opencontainers.image.title="VAmPI vulnerable API" \
      org.opencontainers.image.description="Intentionally vulnerable REST API used by the SentinelCI lab" \
      org.opencontainers.image.source="https://github.com/MADMAN870/sentinelci-devsecops-audit" \
      org.opencontainers.image.licenses="MIT"
# Run as an unprivileged user instead of root.
RUN addgroup -S -g 10001 app && adduser -S -u 10001 -G app app
COPY . /vampi
WORKDIR /vampi
COPY --from=builder /usr/local/lib /usr/local/lib
COPY --from=builder /usr/local/bin /usr/local/bin
# hadolint ignore=DL3064
ENV vulnerable=1
# hadolint ignore=DL3064
RUN chown -R 10001:10001 /vampi
USER 10001:10001

# Container health is checked without shell utilities or extra packages.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/', timeout=3).status < 500 else 1)"]

ENTRYPOINT ["python"]
CMD ["app.py"]
