# syntax=docker/dockerfile:1

# --- Builder stage ---------------------------------------------------------
FROM python:3.12-slim AS builder

WORKDIR /build

# System dependencies needed to build wheels (kept minimal; grows only if a
# future dependency genuinely needs a compiler).
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip \
    && pip wheel --no-cache-dir --wheel-dir /wheels .

# --- Runtime stage -----------------------------------------------------------
FROM python:3.12-slim AS runtime

# Run as a non-root user (defense in depth — this process handles peer
# network traffic and local filesystem access).
RUN useradd --create-home --shell /usr/sbin/nologin securesync
WORKDIR /home/securesync

COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels

RUN install -d -m 0700 -o securesync -g securesync /home/securesync/state /home/securesync/data

USER securesync

# Keep shared data and private device state on separate volumes.
VOLUME ["/home/securesync/data", "/home/securesync/state"]

# Default handshake/transfer/manifest ports; every port is set in
# config.yaml (network.port, network.transfer_port, network.manifest_port).
EXPOSE 8080/tcp 8082/tcp 8083/tcp

ENTRYPOINT ["securesync"]
CMD ["--help"]
