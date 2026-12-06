# Deployment

The Dockerfile and docker-compose.yml in the repository root follow
this page. The systemd unit at the bottom is a template to adapt, not
a shipped file.

## Deployment diagram

```mermaid
flowchart TB
    subgraph HostA["Host A"]
        subgraph ContainerA["Docker container: securesync-a"]
            AppA["securesync process"]
            VolA[("Volume: /home/securesync/data")]
        end
        AppA --- VolA
    end

    subgraph HostB["Host B"]
        subgraph ContainerB["Docker container: securesync-b"]
            AppB["securesync process"]
            VolB[("Volume: /home/securesync/data")]
        end
        AppB --- VolB
    end

    AppA <==>|"Three TCP ports per peer<br/>(authenticated handshake and AEAD frames)"| AppB

    subgraph NativeHost["Alternative: native install (no container)"]
        AppN["securesync process<br/>(systemd service)"]
    end
```

SecureSync can run either as a native process (installed via `pip`) or as a
container — the Dockerfile packages the exact same application, there is no
container-specific code path.

## Running with Docker Compose (local multi-peer demo)

```bash
docker compose up --build
```

`docker-compose.yml` starts two SecureSync instances (`securesync-a`,
`securesync-b`) on a shared bridge network, each with its own data volume
and config file under `examples/`. This is the fastest way to see two
peers discover and sync with each other without needing two physical
machines. The bind-mounted shared folders must exist and be writable by the
container user; create `examples/data/peer-a` and `examples/data/peer-b` on
the host before starting. Private device state is kept in per-peer named
volumes, not in either shared folder. Do not remove those volumes when
recreating the containers. Before upgrading an older demo, back up its
existing database, cache, trust store and identity pair from the stopped
containers and restore them together under the new state mount. Do not
start with an empty identity store if you intend to preserve existing pins.

## Running as a single container

```bash
docker build -t securesync:dev .
docker run -d \
  --name securesync \
  -p 22000:22000/tcp -p 22002:22002/tcp -p 22003:22003/tcp \
  -v securesync-state:/home/securesync/state \
  -v securesync-data:/home/securesync/data \
  -v "$PWD/examples/config/peer-a.yaml:/home/securesync/config.yaml:ro" \
  securesync:dev daemon -c /home/securesync/config.yaml
```

The image runs as a non-root user (`securesync`) — see the Dockerfile.

## Running natively (systemd)

*(Example unit file.)*

```ini
[Unit]
Description=SecureSync file synchronization daemon
After=network-online.target

[Service]
ExecStart=/usr/local/bin/securesync daemon --config /etc/securesync/config.yaml
Restart=on-failure
User=securesync

[Install]
WantedBy=multi-user.target
```

## Ports

| Port | Protocol | Purpose |
|---|---|---|
| 5353 | UDP | mDNS discovery on the local link (requires multicast) |
| 22000 | TCP | Peer A handshake (`network.port`) |
| 22002 | TCP | Peer A chunk transfer (`network.transfer_port`) |
| 22003 | TCP | Peer A manifest exchange (`network.manifest_port`) |

These TCP values are from the example; Peer B uses 22010, 22012 and
22013. The built-in TCP defaults are 8080, 8082 and 8083. Publishing TCP
ports does not enable mDNS across networks. This is SecureSync's own
protocol, not TLS.

## Upgrading

Not covered yet: schema migrations, protocol version negotiation
between an upgraded and a not-yet-upgraded peer, and rollback
guidance. Those land with protocol versioning.
