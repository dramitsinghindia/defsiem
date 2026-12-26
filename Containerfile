# =============================================================================
# DefSIEM container image (server and agent share one image; the command selects the role)
#   podman build -t defsiem:1.0.0 .
#   server: defsiem server run -c /etc/defsiem/server.yml   (default)
#   agent:  defsiem agent run --auto-enroll -c /etc/defsiem/agent.yml
# =============================================================================
FROM docker.io/library/python:3.12-slim-bookworm AS build
ARG SOURCE_DATE_EPOCH
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m venv /opt/defsiem \
 && /opt/defsiem/bin/pip install --no-cache-dir --upgrade pip \
 && /opt/defsiem/bin/pip install --no-cache-dir . \
 && /opt/defsiem/bin/defsiem --version

FROM docker.io/library/python:3.12-slim-bookworm
LABEL org.opencontainers.image.title="DefSIEM" \
      org.opencontainers.image.description="Security information and event management for closed and air-gapped networks" \
      org.opencontainers.image.source="https://github.com/dramitsinghindia/defsiem" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
# Pick up OS security fixes published after the base image was built.
RUN apt-get update -qq && apt-get upgrade -y -qq && rm -rf /var/lib/apt/lists/*
RUN groupadd -g 10001 defsiem \
 && useradd -u 10001 -g 10001 -d /var/lib/defsiem -s /usr/sbin/nologin -M defsiem \
 && install -d -o 10001 -g 10001 -m 0750 /var/lib/defsiem /var/lib/defsiem-agent /var/defsiem/logs /etc/defsiem
COPY --from=build /opt/defsiem /opt/defsiem
ENV PATH=/opt/defsiem/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEFSIEM_LOG_FORMAT=json
USER 10001:10001
EXPOSE 1514 1515 5514 5514/udp 6514 8443
ENTRYPOINT ["defsiem"]
CMD ["server", "run", "-c", "/etc/defsiem/server.yml"]
