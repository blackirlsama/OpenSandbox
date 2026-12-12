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

import asyncio
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock
from uuid import uuid4

import pytest
from docker import APIClient
from docker.errors import APIError, NotFound
from fastapi import HTTPException
from requests import Response

from opensandbox_server.api.schema import (
    CreateSandboxRequest,
    Endpoint,
    ListSandboxesRequest,
    RenewSandboxExpirationRequest,
)
from opensandbox_server.services.constants import (
    SANDBOX_CREATED_AT_LABEL,
    SANDBOX_EXPIRES_AT_LABEL,
    SANDBOX_ID_LABEL,
)
from opensandbox_server.services.swarm.service import (
    SwarmGateway,
    SwarmSandboxService,
    SwarmUpstream,
)
from opensandbox_server.services.swarm.workloads import SwarmWorkloads


class Manager:
    def __init__(self) -> None:
        self.api = Mock(spec=APIClient)
        self.services = {}
        self.networks = {}
        self.tasks = []
        self.api.create_network.side_effect = self.create_network
        self.api.create_service.side_effect = self.create_service
        self.api.inspect_service.side_effect = self.inspect_service
        self.api.services.side_effect = lambda **_: deepcopy(list(self.services.values()))
        self.api.networks.side_effect = lambda **_: deepcopy(list(self.networks.values()))
        self.api.tasks.side_effect = lambda **_: deepcopy(self.tasks)
        self.api.update_service.side_effect = self.update_service
        self.api.remove_service.side_effect = self.services.pop
        self.api.remove_network.side_effect = self.networks.pop

    def create_network(self, name: str, **config: object) -> dict:
        network_id = str(uuid4())
        self.networks[network_id] = {
            "Name": name,
            "Id": network_id,
            "Scope": "swarm",
            "Driver": "overlay",
            "Labels": dict(config["labels"]) if isinstance(config["labels"], dict) else {},
        }
        return {"Id": network_id}

    def create_service(self, task: dict, *, name: str, labels: dict, **options: object) -> dict:
        service_id = str(uuid4())
        self.services[service_id] = {
            "ID": service_id,
            "Version": {"Index": 1},
            "Spec": {
                "Name": name,
                "Labels": labels.copy(),
                "TaskTemplate": task,
                "Mode": options["mode"],
                "EndpointSpec": options["endpoint_spec"],
            },
        }
        return {"ID": service_id}

    def inspect_service(self, identifier: str) -> dict:
        for service in self.services.values():
            if identifier in (service["ID"], service["Spec"]["Name"]):
                return deepcopy(service)
        raise NotFound("No such service")

    def update_service(self, service_id: str, version: int, *, labels: dict, **_: object) -> None:
        service = self.services[service_id]
        if version != service["Version"]["Index"]:
            response = Response()
            response.status_code = 409
            raise APIError("update out of sequence", response=response)
        service["Version"]["Index"] += 1
        service["Spec"]["Labels"] = labels.copy()

    def run_task(self, task_id: str = "bound-task") -> None:
        workload = next(iter(self.services.values()))
        overlay = workload["Spec"]["TaskTemplate"]["Networks"][0]["Target"]
        self.tasks[:] = [
            {
                "ID": task_id,
                "ServiceID": workload["ID"],
                "Status": {"State": "running"},
                "DesiredState": "running",
                "NetworksAttachments": [{"Network": {"ID": overlay}, "Addresses": ["10.0.2.5/24"]}],
            }
        ]


@pytest.fixture
def manager() -> Manager:
    return Manager()


@pytest.fixture
def gateway() -> Mock:
    gateway = Mock(spec=SwarmGateway)
    gateway.is_ready.return_value = False
    gateway.authorize_resolver.side_effect = lambda credentials: credentials == "resolver-key"
    gateway.upstream.return_value = SwarmUpstream(
        "http://relay:32100/ports/44772", "relay", "access"
    )
    gateway.endpoint.return_value = Endpoint(
        endpoint="gateway.example.com/sandbox/44772",
        headers={"OPENSANDBOX-SECURE-ACCESS": "example"},
    )
    return gateway


def service(manager: Manager, gateway: Mock, **settings) -> SwarmSandboxService:
    return SwarmSandboxService(
        SwarmWorkloads(
            manager.api,
            deployment="test",
            prepared_images={"python:3.12": f"registry.example.com/python@sha256:{'b' * 64}"},
        ),
        gateway,
        **settings,
    )


def request(*, timeout: int | None = 600) -> CreateSandboxRequest:
    return CreateSandboxRequest.model_validate(
        {
            "image": {"uri": "python:3.12"},
            "timeout": timeout,
            "resourceLimits": {"cpu": "500m", "memory": "256Mi"},
            "platform": {"os": "linux", "arch": "amd64"},
            "metadata": {"team": "platform"},
            "entrypoint": ["python", "-c", "print('hello swarm')"],
        }
    )


@pytest.mark.asyncio
async def test_lifecycle_binds_only_a_ready_task_and_keeps_it_bound_after_restart(
    manager: Manager,
    gateway: Mock,
) -> None:
    first = service(manager, gateway)
    created = await first.create_sandbox(request())
    assert created.status.state == "Pending"
    assert created.platform and created.platform.arch == "amd64"
    assert created.entrypoint == request().entrypoint

    manager.run_task()
    assert first.get_sandbox(created.id).status.state == "Pending"
    locator = first.get_endpoint(created.id, 44772)
    assert locator == gateway.endpoint.return_value
    assert gateway.endpoint.call_args.args[0].task_id is None
    with pytest.raises(HTTPException) as error:
        first.resolve_upstream("resolver-key", created.id, 44772)
    assert error.value.status_code == 409

    gateway.is_ready.return_value = True
    assert first.get_sandbox(created.id).status.state == "Running"
    assert (
        first.resolve_upstream("resolver-key", created.id, 44772) == gateway.upstream.return_value
    )
    workload, task, port = gateway.upstream.call_args.args
    assert workload.task_id == task.task_id == "bound-task"
    assert port == 44772

    restarted = service(manager, gateway)
    assert restarted.get_sandbox(created.id).status.state == "Running"
    manager.run_task("replacement")
    assert restarted.get_sandbox(created.id).status.state == "Failed"
    with pytest.raises(HTTPException) as error:
        restarted.resolve_upstream("resolver-key", created.id, 44772)
    assert error.value.status_code == 409
    gateway.endpoint.assert_called_once()


@pytest.mark.asyncio
async def test_metadata_and_expiration_survive_restart_and_list_filters(
    manager: Manager,
    gateway: Mock,
) -> None:
    first = service(manager, gateway)
    created = await first.create_sandbox(request())
    patched = first.patch_sandbox_metadata(created.id, {"team": None, "stage": "ci"})
    assert patched.metadata == {"stage": "ci"}
    expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
    assert (
        first.renew_expiration(
            created.id, RenewSandboxExpirationRequest(expires_at=expires_at)
        ).expires_at
        == expires_at
    )

    current = service(manager, gateway).list_sandboxes(
        ListSandboxesRequest.model_validate(
            {
                "filter": {"state": ["Pending"], "metadata": {"stage": "ci"}},
                "pagination": {"page": 1, "pageSize": 1},
            }
        )
    )
    assert current.pagination.total_items == 1
    assert current.items[0].expires_at == expires_at
    image = current.items[0].image
    assert image and image.uri == "python:3.12"


@pytest.mark.asyncio
async def test_reconciliation_rechecks_expiry_and_cleans_owned_orphans(
    manager: Manager,
    gateway: Mock,
) -> None:
    runtime = service(manager, gateway)
    await runtime.create_sandbox(request())
    current = next(iter(manager.services.values()))
    current["Spec"]["Labels"][SANDBOX_EXPIRES_AT_LABEL] = (
        datetime.now(timezone.utc) - timedelta(minutes=1)
    ).isoformat()
    orphan_id = uuid4()
    old = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
    orphan_labels = {
        "opensandbox.io/swarm-deployment": "test",
        SANDBOX_ID_LABEL: str(orphan_id),
        SANDBOX_CREATED_AT_LABEL: old,
    }
    orphan = manager.create_network(f"osb-test-{orphan_id.hex}", labels=orphan_labels)
    foreign = manager.create_network(
        f"osb-test-{orphan_id.hex}",
        labels={**orphan_labels, "opensandbox.io/swarm-deployment": "other"},
    )
    recent_id = uuid4()
    recent = manager.create_network(
        f"osb-test-{recent_id.hex}",
        labels={
            **orphan_labels,
            SANDBOX_ID_LABEL: str(recent_id),
            SANDBOX_CREATED_AT_LABEL: datetime.now(timezone.utc).isoformat(),
        },
    )

    service(manager, gateway).reconcile_once()
    assert manager.services == {}
    assert set(manager.networks) == {foreign["Id"], recent["Id"]}
    assert orphan["Id"] in {call.args[0] for call in gateway.detach.call_args_list}


@pytest.mark.asyncio
async def test_reconciliation_uses_current_expiration_after_a_renewal(
    manager: Manager,
    gateway: Mock,
) -> None:
    runtime = service(manager, gateway)
    created = await runtime.create_sandbox(request())
    snapshot = deepcopy(list(manager.services.values()))
    snapshot[0]["Spec"]["Labels"][SANDBOX_EXPIRES_AT_LABEL] = (
        datetime.now(timezone.utc) - timedelta(minutes=1)
    ).isoformat()
    expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
    runtime.renew_expiration(created.id, RenewSandboxExpirationRequest(expires_at=expires_at))
    manager.api.services.side_effect = None
    manager.api.services.return_value = snapshot

    runtime.reconcile_once()

    assert runtime.get_sandbox(created.id).expires_at == expires_at
    manager.api.remove_service.assert_not_called()
    gateway.detach.assert_not_called()


@pytest.mark.asyncio
async def test_startup_deadline_is_recovered_after_a_configuration_change(
    manager: Manager,
    gateway: Mock,
) -> None:
    first = service(manager, gateway)
    created = await first.create_sandbox(request(timeout=None))
    workload = next(iter(manager.services.values()))
    workload["Spec"]["Labels"]["opensandbox.io/swarm-startup-deadline"] = (
        datetime.now(timezone.utc) - timedelta(seconds=1)
    ).isoformat()

    restarted = service(manager, gateway, startup_timeout=timedelta(hours=1))
    assert restarted.get_sandbox(created.id).status.state == "Failed"
    restarted.reconcile_once()
    assert manager.services == manager.networks == {}


@pytest.mark.asyncio
async def test_delete_resumes_after_gateway_failure_and_blocks_renewal_and_routing(
    manager: Manager,
    gateway: Mock,
) -> None:
    runtime = service(manager, gateway)
    created = await runtime.create_sandbox(request())
    manager.run_task()
    gateway.is_ready.return_value = True
    assert runtime.get_sandbox(created.id).status.state == "Running"
    gateway.detach.side_effect = HTTPException(503)
    with pytest.raises(HTTPException) as error:
        runtime.delete_sandbox(created.id)
    assert error.value.status_code == 503
    manager.api.remove_service.assert_not_called()

    restarted = service(manager, gateway)
    assert restarted.get_sandbox(created.id).status.state == "Stopping"
    with pytest.raises(HTTPException) as error:
        restarted.renew_expiration(
            created.id,
            RenewSandboxExpirationRequest(
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1)
            ),
        )
    assert error.value.status_code == 409
    with pytest.raises(HTTPException) as error:
        restarted.resolve_upstream("resolver-key", created.id, 44772)
    assert error.value.status_code == 409
    gateway.endpoint.assert_not_called()

    gateway.detach.side_effect = None
    restarted.reconcile_once()
    assert manager.services == manager.networks == {}


@pytest.mark.asyncio
async def test_delete_acknowledges_service_removal_before_the_overlay_drains(
    manager: Manager,
    gateway: Mock,
) -> None:
    runtime = service(manager, gateway)
    created = await runtime.create_sandbox(request())
    response = Response()
    response.status_code = 400
    remove = manager.api.remove_network.side_effect
    manager.api.remove_network.side_effect = APIError(
        "Network busy", response=response, explanation="network is in use by task"
    )

    runtime.delete_sandbox(created.id)
    assert not manager.services
    assert manager.networks

    manager.api.remove_network.side_effect = remove
    runtime.reconcile_once()

    assert not manager.networks
    assert manager.api.remove_network.call_count == 2


@pytest.mark.asyncio
async def test_reconciliation_starts_and_stops_and_keeps_manual_sandbox(
    manager: Manager,
    gateway: Mock,
) -> None:
    runtime = service(manager, gateway)
    created = await runtime.create_sandbox(request(timeout=None))
    manager.run_task()
    gateway.is_ready.return_value = True
    seen = asyncio.Event()
    loop = asyncio.get_running_loop()
    original_update = manager.api.update_service.side_effect

    def update_and_signal(*args, **kwargs) -> None:
        original_update(*args, **kwargs)
        loop.call_soon_threadsafe(seen.set)

    manager.api.update_service.side_effect = update_and_signal
    await runtime.start()
    try:
        await asyncio.wait_for(seen.wait(), timeout=5)
    finally:
        await runtime.aclose()

    assert runtime.get_sandbox(created.id).status.state == "Running"
    with pytest.raises(HTTPException) as error:
        runtime.renew_expiration(
            created.id,
            RenewSandboxExpirationRequest(
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1)
            ),
        )
    assert error.value.status_code == 409
    assert manager.api.remove_service.call_count == 0
