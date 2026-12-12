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

from datetime import datetime, timezone
from ipaddress import IPv4Address
from unittest.mock import Mock
from uuid import uuid4

import pytest
from docker import APIClient
from docker.errors import NotFound
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError

from opensandbox_server.api.swarm import swarm_router
from opensandbox_server.config import AppConfig
from opensandbox_server.middleware.auth import AuthMiddleware
from opensandbox_server.services.constants import (
    SANDBOX_CREATED_AT_LABEL,
    SWARM_RESOLVER_HEADER,
    SWARM_RESOLVER_PATH,
)
from opensandbox_server.services.swarm.gateway import DockerSwarmGateway
from opensandbox_server.services.swarm.service import SwarmSandboxService, SwarmUpstream
from opensandbox_server.services.swarm.workloads import SwarmTask, SwarmWorkload

RESOLVER_KEY = "a" * 64


def config_dict(key_file: str) -> dict:
    return {
        "server": {"api_key": "api-key"},
        "runtime": {"type": "swarm", "execd_image": "opensandbox/execd:latest"},
        "swarm": {
            "deployment": "test",
            "management_network": "management",
            "resolver_key_file": key_file,
            "relay_image": "gateway:swarm",
            "prepared_images": {"python": f"registry/python@sha256:{'a' * 64}"},
        },
        "ingress": {
            "mode": "gateway",
            "gateway": {"address": "gateway.example.com", "route": {"mode": "uri"}},
        },
    }


@pytest.fixture
def configuration(tmp_path) -> AppConfig:
    file = tmp_path / "resolver.key"
    file.write_text(RESOLVER_KEY, encoding="ascii")
    return AppConfig.model_validate(config_dict(str(file)))


@pytest.mark.parametrize(
    "extra",
    [
        {"server": {}},
        {"ingress": {"mode": "direct"}},
        {"kubernetes": {}},
        {"renew_intent": {"enabled": True}},
    ],
)
def test_swarm_rejects_incompatible_configuration(extra: dict, monkeypatch) -> None:
    monkeypatch.delenv("OPENSANDBOX_SERVER_API_KEY", raising=False)
    with pytest.raises(ValidationError):
        AppConfig.model_validate({**config_dict("resolver.key"), **extra})


def test_swarm_authentication_exemption_is_limited_to_the_resolver(
    configuration: AppConfig,
) -> None:
    mock = Mock(spec=SwarmSandboxService)

    def resolve(credentials: str, sandbox_id: str, port: int) -> SwarmUpstream:
        if credentials != RESOLVER_KEY:
            raise HTTPException(401)
        return SwarmUpstream(f"http://172.26.0.9:32100/ports/{port}", "relay", "access")

    mock.resolve_upstream.side_effect = resolve
    app = FastAPI()
    app.add_middleware(AuthMiddleware, config=configuration)
    app.include_router(swarm_router(mock))
    client = TestClient(app)
    params: dict[str, str | int] = {"sandbox_id": str(uuid4()), "port": 44772}
    assert client.get(SWARM_RESOLVER_PATH, params=params).status_code == 401
    assert (
        client.get(
            SWARM_RESOLVER_PATH,
            params=params,
            headers={
                "OPEN-SANDBOX-API-KEY": "api-key",
            },
        ).status_code
        == 401
    )
    response = client.get(
        SWARM_RESOLVER_PATH,
        params=params,
        headers={
            SWARM_RESOLVER_HEADER: RESOLVER_KEY,
        },
    )
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["relay_token"] == "relay"
    assert (
        client.get(
            f"{SWARM_RESOLVER_PATH}/extra",
            headers={
                SWARM_RESOLVER_HEADER: RESOLVER_KEY,
            },
        ).status_code
        == 401
    )


def test_swarm_creates_relay_with_only_management_and_sandbox_attachments(
    configuration: AppConfig,
) -> None:
    api = Mock(spec=APIClient)
    management = {
        "Id": "manager-network",
        "Name": "management",
        "Driver": "bridge",
        "Scope": "local",
        "Internal": True,
        "IPAM": {"Config": [{"Subnet": "172.26.0.0/24"}]},
    }
    overlay = {
        "Id": "overlay-id",
        "Name": "sandbox-net",
        "Driver": "overlay",
        "Scope": "swarm",
        "Internal": True,
        "Options": {"encrypted": ""},
        "IPAM": {"Config": [{"Subnet": "10.0.2.0/24"}]},
    }
    api.inspect_network.side_effect = [management, overlay]
    attached = {
        "Id": "relay-id",
        "State": {"Running": True},
        "NetworkSettings": {
            "Networks": {
                "management": {"NetworkID": "manager-network", "IPAddress": "172.26.0.9"},
                "sandbox-net": {"NetworkID": "overlay-id", "IPAddress": "10.0.2.6"},
            }
        },
    }
    api.inspect_container.side_effect = [NotFound("No relay"), attached]
    api.create_container.return_value = {"Id": "relay-id"}
    assert configuration.swarm is not None and configuration.ingress is not None
    gateway = DockerSwarmGateway(api, configuration.swarm, configuration.ingress)
    workload = SwarmWorkload(
        uuid4(),
        "service",
        "overlay-id",
        1,
        {
            SANDBOX_CREATED_AT_LABEL: datetime.now(timezone.utc).isoformat(),
        },
    )
    task = SwarmTask("task-a", IPv4Address("10.0.2.5"))

    upstream = gateway.upstream(workload, task, 8123)
    assert upstream.url == "http://172.26.0.9:32100/ports/8123"
    public_endpoint = gateway.endpoint(workload, 8123, None)
    assert public_endpoint.headers == {"OpenSandbox-Secure-Access": upstream.access_token}
    assert upstream.relay_token != upstream.access_token
    assert gateway.authorize_resolver(RESOLVER_KEY)
    assert not gateway.authorize_resolver(upstream.relay_token)

    assert set(api.create_networking_config.call_args.args[0]) == {"management", "sandbox-net"}
    host = api.create_host_config.call_args.kwargs
    assert host["cap_drop"] == ["ALL"]
    assert host["sysctls"] == {"net.ipv4.ip_forward": "0"}
    opts = api.create_container.call_args.kwargs
    assert opts["environment"] == {"OPENSANDBOX_SWARM_RELAY_TOKEN": upstream.relay_token}
    assert opts["user"] == "65534:65534"
    assert opts["command"][-2:] == ["--target", "10.0.2.5"]
    api.start.assert_called_once_with("relay-id")
    gateway.close()
