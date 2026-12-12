# Copyright 2025 The OpenSandbox Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Ingress routes through disposable relays, each attached to one sandbox overlay."""

import hmac
import re
from datetime import timedelta
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
from pathlib import Path

import docker
import httpx
from docker import APIClient
from docker.errors import ImageNotFound, NotFound
from fastapi import HTTPException

from opensandbox_server.api.schema import Endpoint
from opensandbox_server.config import AppConfig, IngressConfig, SwarmRuntimeConfig
from opensandbox_server.services.constants import (
    DEFAULT_EXECD_PORT,
    OPEN_SANDBOX_SECURE_ACCESS_HEADER,
    RESERVED_LABEL_PREFIX,
    SWARM_RELAY_HEADER,
)
from opensandbox_server.services.helpers import format_ingress_endpoint
from opensandbox_server.services.signing import (
    build_canonical_bytes,
    compute_signature,
    encode_expires_b36,
)
from opensandbox_server.services.swarm.service import SwarmSandboxService, SwarmUpstream
from opensandbox_server.services.swarm.workloads import SwarmTask, SwarmWorkload, SwarmWorkloads

_RELAY_PORT = 32100
_RELAY_LABEL = f"{RESERVED_LABEL_PREFIX}swarm-relay"
_NETWORK_LABEL = f"{RESERVED_LABEL_PREFIX}swarm-network-id"
_TASK_LABEL = f"{RESERVED_LABEL_PREFIX}swarm-task-id"


class DockerSwarmGateway:
    """Manage trusted relays and issue OpenSandbox ingress locators."""

    def __init__(self, api: APIClient, swarm: SwarmRuntimeConfig, ingress: IngressConfig) -> None:
        key = Path(swarm.resolver_key_file).read_text(encoding="ascii").strip()
        if not re.fullmatch(r"[0-9a-f]{64}", key):
            raise ValueError("Swarm resolver key file must contain 64 lowercase hex characters")
        self._api = api
        self._ingress = ingress
        self._key = key.encode("ascii")
        self._deployment = swarm.deployment
        self._relay_image = swarm.relay_image
        network = api.inspect_network(swarm.management_network)
        unique_bridge = (
            network.get("Driver") == "bridge"
            and network.get("Scope") == "local"
            and network.get("Name") != "bridge"
            and network.get("Internal") is True
        )
        if not unique_bridge:
            raise ValueError("Swarm management network must be a dedicated internal Docker bridge")
        self._management_id = network["Id"]
        self._management_name = network["Name"]
        self._management_subnet = _network_subnet(network)
        self._http = httpx.Client(timeout=2.0, trust_env=False)

    def close(self) -> None:
        self._http.close()

    def authorize_resolver(self, credentials: str) -> bool:
        return hmac.compare_digest(self._key, credentials.encode("utf-8"))

    def endpoint(self, workload: SwarmWorkload, port: int, expires: int | None) -> Endpoint:
        sandbox_id = str(workload.sandbox_id)
        if expires is None:
            endpoint = format_ingress_endpoint(self._ingress, sandbox_id, port)
            assert endpoint is not None
            endpoint.headers = {
                **(endpoint.headers or {}),
                OPEN_SANDBOX_SECURE_ACCESS_HEADER: self._access_token(workload),
            }
            return endpoint
        secure = self._ingress.secure_access
        if secure is None:
            raise HTTPException(
                400,
                detail={
                    "code": "SANDBOX::INVALID_PARAMETER",
                    "message": "Signed endpoints require ingress.secure_access",
                },
            )
        encoded = encode_expires_b36(expires)
        signature = compute_signature(
            secure.get_active_secret_bytes(),
            secure.active_key,
            build_canonical_bytes(sandbox_id, port, encoded),
        )
        endpoint = format_ingress_endpoint(
            self._ingress, sandbox_id, port, expires_b36=encoded, signature=signature
        )
        assert endpoint is not None
        return endpoint

    def is_ready(self, workload: SwarmWorkload, task: SwarmTask) -> bool:
        relay = self._ensure_relay(workload, task)
        address = self._relay_address(relay, workload)
        if address is None:
            return False
        url = f"http://{address}:{_RELAY_PORT}/ports/{DEFAULT_EXECD_PORT}/ping"
        try:
            with self._http.stream(
                "GET", url, headers={SWARM_RELAY_HEADER: self._relay_token(workload, task)}
            ) as response:
                return response.status_code == 200
        except httpx.RequestError:
            return False

    def upstream(self, workload: SwarmWorkload, task: SwarmTask, port: int) -> SwarmUpstream:
        relay = self._ensure_relay(workload, task)
        address = self._relay_address(relay, workload)
        if address is None:
            raise HTTPException(
                409,
                detail={
                    "code": "SWARM::RELAY_UNAVAILABLE",
                    "message": "Swarm relay is not ready",
                },
            )
        return SwarmUpstream(
            url=f"http://{address}:{_RELAY_PORT}/ports/{port}",
            relay_token=self._relay_token(workload, task),
            access_token=self._access_token(workload),
        )

    def detach(self, network_id: str) -> None:
        labels = {_RELAY_LABEL: self._deployment, _NETWORK_LABEL: network_id}
        for relay in self._api.containers(
            all=True, filters={"label": [f"{key}={value}" for key, value in labels.items()]}
        ):
            if all((relay.get("Labels") or {}).get(key) == value for key, value in labels.items()):
                try:
                    self._api.remove_container(relay["Id"], force=True)
                except NotFound:
                    pass

    def _inspect_relay(self, workload: SwarmWorkload, task: SwarmTask) -> dict | None:
        try:
            relay = self._api.inspect_container(self._relay_name(workload))
        except NotFound:
            return None
        labels = (relay.get("Config") or {}).get("Labels") or {}
        if (
            labels.get(_RELAY_LABEL) != self._deployment
            or labels.get(_NETWORK_LABEL) != workload.network_id
        ):
            raise HTTPException(
                409,
                detail={
                    "code": "SWARM::RELAY_CONFLICT",
                    "message": "Swarm relay identity has changed",
                },
            )
        if labels.get(_TASK_LABEL) != task.task_id:
            if workload.task_id is not None:
                raise HTTPException(
                    409,
                    detail={
                        "code": "SWARM::RELAY_CONFLICT",
                        "message": "Swarm relay task has changed",
                    },
                )
            self._api.remove_container(relay["Id"], force=True)
            return None
        return relay

    def _ensure_relay(self, workload: SwarmWorkload, task: SwarmTask) -> dict:
        relay = self._inspect_relay(workload, task)
        if relay is None:
            try:
                self._api.inspect_image(self._relay_image)
            except ImageNotFound:
                self._api.pull(self._relay_image)
            overlay = self._api.inspect_network(workload.network_id)
            if not (
                overlay.get("Id") == workload.network_id
                and overlay.get("Internal") is True
                and overlay.get("Driver") == "overlay"
                and overlay.get("Scope") == "swarm"
                and "encrypted" in (overlay.get("Options") or {})
            ):
                raise ValueError("Swarm relay requires an encrypted internal overlay")
            overlay_subnet = _network_subnet(overlay)
            if task.address not in overlay_subnet or overlay_subnet.overlaps(
                self._management_subnet
            ):
                raise ValueError(
                    "Swarm task or management address conflicts with the overlay subnet"
                )
            host = self._api.create_host_config(
                network_mode=self._management_name,
                cap_drop=["ALL"],
                read_only=True,
                security_opt=["no-new-privileges"],
                mem_limit="64m",
                pids_limit=64,
                sysctls={"net.ipv4.ip_forward": "0"},
                restart_policy={"Name": "unless-stopped"},
            )
            networks = self._api.create_networking_config(
                {
                    self._management_name: self._api.create_endpoint_config(),
                    overlay["Name"]: self._api.create_endpoint_config(),
                }
            )
            relay_id = self._api.create_container(
                self._relay_image,
                name=self._relay_name(workload),
                command=[
                    "swarm-relay",
                    "--port",
                    str(_RELAY_PORT),
                    "--management-subnet",
                    str(self._management_subnet),
                    "--sandbox-subnet",
                    str(overlay_subnet),
                    "--target",
                    str(task.address),
                ],
                user="65534:65534",
                environment={"OPENSANDBOX_SWARM_RELAY_TOKEN": self._relay_token(workload, task)},
                labels=self._relay_labels(workload, task),
                host_config=host,
                networking_config=networks,
            )["Id"]
        else:
            if (relay.get("State") or {}).get("Running") is True:
                return relay
            relay_id = relay["Id"]
        self._api.start(relay_id)
        return self._api.inspect_container(relay_id)

    def _relay_address(self, relay: dict, workload: SwarmWorkload) -> IPv4Address | None:
        if (relay.get("State") or {}).get("Running") is not True:
            return None
        networks = (relay.get("NetworkSettings") or {}).get("Networks") or {}
        if {attachment.get("NetworkID") for attachment in networks.values()} != {
            workload.network_id,
            self._management_id,
        }:
            return None
        attachment = networks.get(self._management_name) or {}
        if attachment.get("NetworkID") != self._management_id:
            return None
        address = attachment.get("IPAddress")
        if not address:
            return None
        ip = ip_address(address)
        return ip if isinstance(ip, IPv4Address) and ip in self._management_subnet else None

    def _relay_name(self, workload: SwarmWorkload) -> str:
        return f"osb-{self._deployment}-{workload.sandbox_id.hex}-relay"

    def _relay_labels(self, workload: SwarmWorkload, task: SwarmTask) -> dict[str, str]:
        return {
            _RELAY_LABEL: self._deployment,
            _NETWORK_LABEL: workload.network_id,
            _TASK_LABEL: task.task_id,
        }

    def _access_token(self, workload: SwarmWorkload) -> str:
        return self._token("access", str(workload.sandbox_id), workload.service_id)

    def _relay_token(self, workload: SwarmWorkload, task: SwarmTask) -> str:
        return self._token("relay", workload.network_id, workload.service_id, task.task_id)

    def _token(self, *scope: str) -> str:
        return hmac.digest(self._key, "\0".join(scope).encode("ascii"), "sha256").hex()


def _network_subnet(network: dict) -> IPv4Network:
    subnets = [
        ip_network(pool["Subnet"]) for pool in network["IPAM"]["Config"] if pool.get("Subnet")
    ]
    ipv4 = [subnet for subnet in subnets if isinstance(subnet, IPv4Network)]
    if len(ipv4) != 1:
        raise ValueError("Swarm relay requires one IPv4 subnet per network")
    return ipv4[0]


def create_swarm_service(config: AppConfig) -> SwarmSandboxService:
    if config.swarm is None or config.ingress is None:
        raise ValueError("Swarm requires configured workload and ingress settings")
    api = docker.from_env(timeout=10).api
    try:
        info = api.info()
        if info.get("OSType") != "linux" or not info.get("Swarm", {}).get("ControlAvailable"):
            raise ValueError("Swarm requires a Docker Engine running as a Linux Swarm manager")
        version = api.version().get("ApiVersion", "")
        if not re.fullmatch(r"\d+\.\d+", version) or tuple(map(int, version.split("."))) < (1, 44):
            raise ValueError("Swarm requires Docker Engine API 1.44 or newer")
        gateway = DockerSwarmGateway(api, config.swarm, config.ingress)
        workloads = SwarmWorkloads(
            api,
            deployment=config.swarm.deployment,
            prepared_images=config.swarm.prepared_images,
            placement_constraints=config.swarm.placement_constraints,
            execd_run_as_init=config.runtime.execd_run_as_init,
            execd_isolation_config=config.runtime.execd_isolation_config,
        )
        return SwarmSandboxService(
            workloads,
            gateway,
            max_timeout_seconds=config.server.max_sandbox_timeout_seconds,
            startup_timeout=timedelta(seconds=config.swarm.startup_timeout_seconds),
        )
    except Exception:
        api.close()
        raise
