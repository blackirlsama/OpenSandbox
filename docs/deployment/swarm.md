---
title: Docker Swarm deployment
description: Run OpenSandbox sandboxes on Linux Docker Swarm workers.
---

# Docker Swarm deployment

The Swarm runtime schedules one service per sandbox on eligible Linux workers. Run one OpenSandbox lifecycle server and one OpenSandbox Ingress instance on the manager. Commands, files, terminals, and HTTP or WebSocket applications use the existing SDK and endpoint API.

## Prerequisites

- A Linux Swarm manager running Docker Engine API 1.44 or newer and at least one eligible Linux worker. The cluster must support encrypted overlay networks.
- A registry reachable by every eligible worker. Each worker needs access to the prepared images through the registry.
- Server and Ingress images from the same OpenSandbox source revision with Swarm support, and a compatible Linux execd image.

## Prepare an image

The example recipe stages the OpenSandbox bootstrap and runtime files into a Debian-based Python image. Run from the repository root and replace the registry and execd image references with your own values.

```bash
export REGISTRY=registry.example.com/opensandbox
export EXECD_IMAGE='opensandbox/execd:<compatible-version>'

docker build -f server/opensandbox_server/examples/swarm-sandbox.Dockerfile \
  --build-arg EXECD_IMAGE="$EXECD_IMAGE" \
  -t "$REGISTRY/python:3.12-swarm" .
docker push "$REGISTRY/python:3.12-swarm"
```

Copy the SHA-256 digest printed by `docker push` into the configuration. Use image variants prepared for every target architecture. The original request image name is the key in the catalog. For private registry images, configure registry credentials for the lifecycle server's Docker client so it can pass them to Swarm.

## Configure the manager

Create a private Docker bridge for Ingress, the server, and the trusted relays. Generate a shared resolver key and set a separate lifecycle API key.

```bash
docker network create --driver bridge --internal osb-swarm-control
(umask 077; openssl rand -hex 32 > swarm-resolver.key)
export OPENSANDBOX_SERVER_API_KEY="$(openssl rand -hex 32)"
```

Save the following as `swarm.toml`. Replace the image references, digest, and gateway address. The example gateway listens on localhost for verification.

```toml
[server]
host = "0.0.0.0"
port = 8080

[runtime]
type = "swarm"
execd_image = "opensandbox/execd:<compatible-version>"

[swarm]
deployment = "example"
management_network = "osb-swarm-control"
relay_image = "local/opensandbox-ingress:swarm"
resolver_key_file = "/run/secrets/swarm-resolver.key"
# placement_constraints = ["node.labels.opensandbox == true"]

[swarm.prepared_images]
"python:3.12-slim" = "registry.example.com/opensandbox/python@sha256:<published-digest>"

[ingress]
mode = "gateway"
gateway.address = "localhost:28888"
gateway.route.mode = "uri"
```

Build the manager images if needed, then start two standalone containers on the manager.

```bash
docker build -f server/Dockerfile -t local/opensandbox-server:swarm server
docker build -f components/ingress/Dockerfile -t local/opensandbox-ingress:swarm .

docker run -d --name osb-swarm-server -p 127.0.0.1:8080:8080 \
  -e OPENSANDBOX_SERVER_API_KEY \
  --mount type=bind,source="$PWD/swarm.toml",target=/etc/opensandbox/config.toml,readonly \
  --mount type=bind,source="$PWD/swarm-resolver.key",target=/run/secrets/swarm-resolver.key,readonly \
  --mount type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock \
  local/opensandbox-server:swarm
docker network connect osb-swarm-control osb-swarm-server

docker run -d --name osb-swarm-ingress -p 127.0.0.1:28888:28888 \
  -e OPENSANDBOX_SWARM_RESOLVER_URL=http://osb-swarm-server:8080 \
  -e OPENSANDBOX_SWARM_RESOLVER_KEY_FILE=/run/secrets/swarm-resolver.key \
  --mount type=bind,source="$PWD/swarm-resolver.key",target=/run/secrets/swarm-resolver.key,readonly \
  local/opensandbox-ingress:swarm --provider-type swarm --mode uri
docker network connect osb-swarm-control osb-swarm-ingress
```

For remote clients, configure the public Ingress address and put TLS in front of both public listeners. The server owns the Docker socket. Ingress uses the resolver key over the private management bridge. The gateway forwards only to the relay for the currently bound task. Keep the key file stable across restarts. Replacing it invalidates previously issued endpoint credentials and requires recreating existing relays and sandboxes.

By default, `GET /v1/sandboxes/{id}/endpoints/{port}` returns an `OpenSandbox-Secure-Access` header. Preserve this header when calling the endpoint directly. SDK clients apply it automatically. Browser WebSocket clients can use a signed URI when they cannot send the access header. To issue signed endpoints, configure `[ingress.secure_access]` on the server and the same signing keys on Ingress using its `--secure-access-keys` flag.

## Verify

Create a sandbox using the normal lifecycle API and request an execd endpoint. Supply the endpoint header on requests to `/ping`. A startup route can be issued immediately and becomes usable after the worker task is ready.

```bash
curl --fail-with-body -X POST http://localhost:8080/v1/sandboxes \
  -H "OPEN-SANDBOX-API-KEY: $OPENSANDBOX_SERVER_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"image":{"uri":"python:3.12-slim"},"entrypoint":["sleep","3600"],"timeout":600,"resourceLimits":{"cpu":"500m","memory":"256Mi"}}'
```

Look up the sandbox by ID to see its lifecycle state. On the manager, use `docker service ls` and `docker service ps` to verify worker placement. The API supports metadata updates, expiration renewal for timed sandboxes, and deletion. Timed sandboxes and interrupted provisioning are reconciled after a server restart.

Each sandbox uses an internal encrypted overlay and one manager-local relay. Sandboxes have no external egress in this release. The Swarm runtime also omits pause and resume, snapshots, volumes, warm pools, and multi-tenant server mode. A stopped or replaced task loses routing under its original sandbox ID.
