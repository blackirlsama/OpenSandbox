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

from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
from unittest.mock import Mock
from uuid import uuid4

import pytest
from docker import APIClient
from docker.errors import APIError, NotFound
from fastapi import HTTPException
from requests import Response
from requests.exceptions import ReadTimeout

from opensandbox_server.api.schema import CreateSandboxRequest
from opensandbox_server.services.constants import (
    SANDBOX_CREATED_AT_LABEL,
    SANDBOX_EXPIRES_AT_LABEL,
    SANDBOX_ID_LABEL,
)
from opensandbox_server.services.swarm.workloads import SwarmTask, SwarmWorkload, SwarmWorkloads

PREPARED_IMAGE = f"registry.example.com/opensandbox/python@sha256:{'a' * 64}"


@pytest.fixture
def manager() -> Mock:
    api = Mock(spec=APIClient)
    api.create_network.return_value = {"Id": "overlay-id"}
    api.create_service.return_value = {"ID": "service-id"}
    api.networks.return_value = []
    api.tasks.return_value = []
    return api


@pytest.fixture
def workloads(manager: Mock) -> SwarmWorkloads:
    return SwarmWorkloads(
        manager,
        deployment="ci",
        prepared_images={"python:3.12": PREPARED_IMAGE},
        placement_constraints=["node.labels.sandbox == true"],
    )


def sandbox_request(**overrides: object) -> CreateSandboxRequest:
    return CreateSandboxRequest.model_validate(
        {
            "image": {"uri": "python:3.12"},
            "entrypoint": ["python", "-c", "print('hello swarm')"],
            "resourceLimits": {"cpu": "500m", "memory": "256Mi"},
            "env": {"DEMO": "true", "EMPTY": None},
            "metadata": {"team": "platform"},
            **overrides,
        }
    )


def create_workload(manager: Mock, workloads: SwarmWorkloads, **overrides: object) -> SwarmWorkload:
    def inspect_created_service(_: str) -> dict:
        args, create = manager.create_service.call_args
        return {
            "ID": "service-id",
            "Version": {"Index": 12},
            "Spec": {
                "Name": create["name"],
                "Labels": create["labels"],
                "TaskTemplate": args[0],
                "Mode": create["mode"],
                "EndpointSpec": create["endpoint_spec"],
            },
        }

    manager.inspect_service.side_effect = inspect_created_service
    expiry = datetime(2026, 12, 13, 9, tzinfo=timezone(timedelta(hours=8)))
    return workloads.create(uuid4(), sandbox_request(**overrides), expires_at=expiry)


def running_task(task_id: str = "original", network_id: str = "overlay-id") -> dict:
    return {
        "ID": task_id,
        "ServiceID": "service-id",
        "DesiredState": "running",
        "Status": {"State": "running"},
        "NetworksAttachments": [
            {"Network": {"ID": network_id}, "Addresses": ["10.0.1.4/24"]},
        ],
    }


def test_create_schedules_digest_pinned_task_on_private_overlay(
    manager: Mock,
    workloads: SwarmWorkloads,
) -> None:
    workload = create_workload(
        manager,
        workloads,
        platform={"os": "linux", "arch": "arm64"},
        resourceRequests={"cpu": "250m", "memory": "128Mi"},
    )
    network = manager.create_network.call_args
    assert network.args == (f"osb-ci-{workload.sandbox_id.hex}",)
    assert network.kwargs == {
        "driver": "overlay",
        "scope": "swarm",
        "internal": True,
        "attachable": True,
        "check_duplicate": True,
        "options": {"encrypted": ""},
        "labels": {
            "opensandbox.io/swarm-deployment": "ci",
            SANDBOX_ID_LABEL: str(workload.sandbox_id),
            SANDBOX_CREATED_AT_LABEL: workload.created_at.isoformat(),
        },
    }

    create = manager.create_service.call_args
    assert create.kwargs["mode"] == {"replicated": {"Replicas": 1}}
    assert create.kwargs["endpoint_spec"] == {"Mode": "dnsrr"}
    assert create.kwargs["name"] == network.args[0]
    task = create.args[0]
    assert task["Networks"] == [{"Target": "overlay-id"}]
    assert task["RestartPolicy"]["Condition"] == "none"
    assert task["Resources"] == {
        "Limits": {"NanoCPUs": 500_000_000, "MemoryBytes": 256 * 1024**2},
        "Reservations": {"NanoCPUs": 250_000_000, "MemoryBytes": 128 * 1024**2},
    }
    assert task["Placement"] == {
        "Constraints": [
            "node.role == worker",
            "node.platform.os == linux",
            "node.labels.sandbox == true",
        ],
        "Platforms": [{"OS": "linux", "Architecture": "arm64"}],
    }
    container = task["ContainerSpec"]
    assert container["Image"] == PREPARED_IMAGE
    assert container["Command"] == ["/opt/opensandbox/bootstrap.sh"]
    assert container["Args"] == ["python", "-c", "print('hello swarm')"]
    assert container["Env"] == ["DEMO=true", f"OPENSANDBOX_ID={workload.sandbox_id}"]
    assert set(container["CapabilityDrop"]) == {"NET_ADMIN", "NET_RAW"}
    assert workload.expires_at == datetime(2026, 12, 13, 1, tzinfo=timezone.utc)
    assert workload.labels["team"] == "platform"


@pytest.mark.parametrize(
    "overrides",
    [
        {"image": {"uri": "unregistered:latest"}},
        {"env": {"EXECD": "/tmp/other"}},
        {"metadata": {SANDBOX_ID_LABEL: "another-sandbox"}},
        {"resourceLimits": {"memory": "-1Mi"}},
        {"resourceLimits": {"cpu": "0.0000000001"}},
        {"resourceLimits": {"gpu": "1"}},
        {"resourceRequests": {"cpu": "2"}},
        {"platform": {"os": "windows", "arch": "amd64"}},
        {"networkPolicy": {}},
    ],
)
def test_invalid_requests_leave_no_swarm_resources(
    manager: Mock,
    workloads: SwarmWorkloads,
    overrides: dict,
) -> None:
    with pytest.raises(HTTPException) as exc:
        workloads.create(uuid4(), sandbox_request(**overrides), expires_at=None)
    assert exc.value.status_code == 400
    manager.create_network.assert_not_called()
    manager.create_service.assert_not_called()


def test_create_rolls_back_overlay_after_manager_rejection(
    manager: Mock,
    workloads: SwarmWorkloads,
) -> None:
    response = Response()
    response.status_code = 400
    manager.create_service.side_effect = APIError("Rejected service", response=response)
    with pytest.raises(APIError):
        workloads.create(uuid4(), sandbox_request(), expires_at=None)
    manager.remove_network.assert_called_once_with("overlay-id")


def test_create_keeps_owned_overlay_when_service_result_is_unknown(
    manager: Mock,
    workloads: SwarmWorkloads,
) -> None:
    manager.create_service.side_effect = ReadTimeout()
    with pytest.raises(ReadTimeout):
        workloads.create(uuid4(), sandbox_request(), expires_at=None)
    manager.remove_network.assert_not_called()


def test_binding_rejects_replacement_and_foreign_overlay(
    manager: Mock,
    workloads: SwarmWorkloads,
) -> None:
    workload = create_workload(manager, workloads)
    manager.tasks.return_value = [running_task(network_id="unrelated-overlay")]
    assert workloads.find_running_task(workload) is None

    manager.tasks.return_value = [running_task()]
    task = workloads.find_running_task(workload)
    assert task == SwarmTask(task_id="original", address=IPv4Address("10.0.1.4"))
    assert task is not None
    workloads.bind_task(workload, task)

    binding = manager.update_service.call_args
    labels = binding.kwargs["labels"]
    assert binding.args == ("service-id", 12)
    assert "fetch_current_spec" not in binding.kwargs
    assert binding.kwargs["task_template"] == manager.create_service.call_args.args[0]
    assert (
        binding.kwargs["endpoint_spec"] == manager.create_service.call_args.kwargs["endpoint_spec"]
    )
    assert labels["opensandbox.io/swarm-task-id"] == "original"

    service = manager.inspect_service("service-id")
    service["Spec"]["Labels"] = labels
    manager.inspect_service.side_effect = None
    manager.inspect_service.return_value = service
    recovered = workloads.get(workload.sandbox_id)
    assert recovered is not None
    assert workloads.find_running_task(recovered) == task

    manager.tasks.return_value = [running_task("replacement")]
    assert workloads.find_running_task(recovered) is None
    with pytest.raises(ValueError, match="different or inactive"):
        workloads.bind_task(recovered, SwarmTask("replacement", task.address))


def test_metadata_and_expiration_updates_use_a_versioned_label_write(
    manager: Mock,
    workloads: SwarmWorkloads,
) -> None:
    workload = create_workload(manager, workloads)
    expiry = datetime(2026, 12, 14, tzinfo=timezone.utc)
    workloads.renew_expiration(workload, expiry)
    update = manager.update_service.call_args
    assert update.args == ("service-id", 12)
    assert update.kwargs["labels"] == {
        **workload.labels,
        SANDBOX_EXPIRES_AT_LABEL: expiry.isoformat(),
    }

    workloads.patch_metadata(workload, {"team": None, "release": "test"})
    labels = manager.update_service.call_args.kwargs["labels"]
    assert "team" not in labels
    assert labels["release"] == "test"
    assert labels[SANDBOX_ID_LABEL] == str(workload.sandbox_id)
    with pytest.raises(HTTPException):
        workloads.patch_metadata(workload, {SANDBOX_ID_LABEL: None})


def test_list_filters_service_names_and_deployment_labels(
    manager: Mock,
    workloads: SwarmWorkloads,
) -> None:
    owned = create_workload(manager, workloads)
    service = manager.inspect_service("service-id")
    spec = service["Spec"]
    manager.services.return_value = [
        {"ID": "wrong-name", "Spec": {**spec, "Name": "manual-service"}},
        {
            "ID": "wrong-deployment",
            "Spec": {
                **spec,
                "Labels": {**spec["Labels"], "opensandbox.io/swarm-deployment": "other"},
            },
        },
        service,
    ]
    assert workloads.list_workloads() == [owned]


def test_delete_retries_network_after_service_has_disappeared(
    manager: Mock,
    workloads: SwarmWorkloads,
) -> None:
    workload = create_workload(manager, workloads)
    name = manager.create_network.call_args.args[0]
    labels = manager.create_network.call_args.kwargs["labels"]
    overlay = {"Name": name, "Scope": "swarm", "Driver": "overlay", "Labels": labels}
    manager.networks.return_value = [
        {**overlay, "Id": "other-deployment", "Labels": {}},
        {**overlay, "Id": "similar-name", "Name": f"{name}-another"},
        {**overlay, "Id": "overlay-id"},
    ]
    conflict = Response()
    conflict.status_code = 409
    manager.remove_network.side_effect = [
        APIError("Conflict", response=conflict, explanation="network has active endpoints"),
        True,
    ]
    assert workloads.delete(workload.sandbox_id) is False
    manager.remove_service.assert_called_once_with("service-id")

    manager.inspect_service.side_effect = NotFound("Service already removed")
    assert workloads.delete(workload.sandbox_id) is True
    manager.remove_service.assert_called_once()
    assert [call.args for call in manager.remove_network.call_args_list] == [
        ("overlay-id",),
        ("overlay-id",),
    ]
