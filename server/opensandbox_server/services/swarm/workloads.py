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

"""Manager-side Swarm workload operations for the sandbox lifecycle provider."""

import logging
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import IPv4Address, ip_interface
from uuid import UUID

from docker import APIClient
from docker.errors import APIError, NotFound
from docker.types import (
    ContainerSpec,
    EndpointSpec,
    Placement,
    Resources,
    RestartPolicy,
    ServiceMode,
    TaskTemplate,
)
from fastapi import HTTPException

from opensandbox_server.api.schema import CreateSandboxRequest, PlatformSpec
from opensandbox_server.services.constants import (
    RESERVED_LABEL_PREFIX,
    SANDBOX_CREATED_AT_LABEL,
    SANDBOX_EXPIRES_AT_LABEL,
    SANDBOX_ID_LABEL,
    SANDBOX_PLATFORM_ARCH_LABEL,
    SANDBOX_PLATFORM_OS_LABEL,
    SandboxErrorCodes,
)
from opensandbox_server.services.helpers import parse_memory_limit, parse_nano_cpus
from opensandbox_server.services.sandbox_service import SandboxService
from opensandbox_server.services.validators import ensure_metadata_labels, ensure_platform_valid

logger = logging.getLogger(__name__)

_DEPLOYMENT_LABEL = f"{RESERVED_LABEL_PREFIX}swarm-deployment"
_NETWORK_LABEL = f"{RESERVED_LABEL_PREFIX}swarm-network-id"
_TASK_LABEL = f"{RESERVED_LABEL_PREFIX}swarm-task-id"
_IMAGE_LABEL = f"{RESERVED_LABEL_PREFIX}swarm-request-image"
_STOPPING_LABEL = f"{RESERVED_LABEL_PREFIX}swarm-stopping"
_STARTUP_DEADLINE_LABEL = f"{RESERVED_LABEL_PREFIX}swarm-startup-deadline"
_TERMINAL_TASK_STATES = frozenset(
    {"complete", "failed", "rejected", "shutdown", "orphaned", "remove"}
)

_BOOTSTRAP = "/opt/opensandbox/bootstrap.sh"
_PINNED_IMAGE = re.compile(r"[^@\s]+@sha256:[0-9a-f]{64}")
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


@dataclass(frozen=True)
class SwarmWorkload:
    sandbox_id: UUID
    service_id: str
    network_id: str
    version: int
    labels: Mapping[str, str]
    entrypoint: tuple[str, ...] = ()
    service_spec: dict = field(default_factory=dict, repr=False)

    @property
    def created_at(self) -> datetime:
        return datetime.fromisoformat(self.labels[SANDBOX_CREATED_AT_LABEL])

    @property
    def image(self) -> str:
        return self.labels[_IMAGE_LABEL]

    @property
    def platform(self) -> PlatformSpec | None:
        if SANDBOX_PLATFORM_OS_LABEL not in self.labels:
            return None
        return PlatformSpec(
            os=self.labels[SANDBOX_PLATFORM_OS_LABEL],
            arch=self.labels[SANDBOX_PLATFORM_ARCH_LABEL],
        )

    @property
    def expires_at(self) -> datetime | None:
        expiry = self.labels.get(SANDBOX_EXPIRES_AT_LABEL)
        return datetime.fromisoformat(expiry) if expiry is not None else None

    @property
    def startup_deadline(self) -> datetime | None:
        deadline = self.labels.get(_STARTUP_DEADLINE_LABEL)
        return datetime.fromisoformat(deadline) if deadline is not None else None

    @property
    def task_id(self) -> str | None:
        return self.labels.get(_TASK_LABEL)

    @property
    def stopping(self) -> bool:
        return self.labels.get(_STOPPING_LABEL) == "true"


@dataclass(frozen=True)
class SwarmTask:
    task_id: str
    address: IPv4Address


@dataclass(frozen=True)
class SwarmNetwork:
    sandbox_id: UUID
    network_id: str
    created_at: datetime
    startup_deadline: datetime | None = None


class SwarmWorkloads:
    """Manage Swarm services and overlays owned by one server deployment."""

    def __init__(
        self,
        api: APIClient,
        *,
        deployment: str,
        prepared_images: Mapping[str, str],
        placement_constraints: Sequence[str] = (),
        execd_run_as_init: bool = False,
        execd_isolation_config: str | None = None,
    ) -> None:
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,22}[a-z0-9])?", deployment):
            raise ValueError(
                "Swarm deployment must be a lowercase DNS label of up to 24 characters"
            )
        if not prepared_images or any(
            not _PINNED_IMAGE.fullmatch(image) for image in prepared_images.values()
        ):
            raise ValueError("Swarm requires a catalog of digest-pinned prepared images")

        self._api = api
        self._deployment = deployment
        self._images = dict(prepared_images)
        self._execd_run_as_init = execd_run_as_init
        self._execd_isolation_config = execd_isolation_config
        self._constraints = (
            "node.role == worker",
            "node.platform.os == linux",
            *placement_constraints,
        )

    def create(
        self,
        sandbox_id: UUID,
        request: CreateSandboxRequest,
        *,
        expires_at: datetime | None,
        startup_deadline: datetime | None = None,
    ) -> SwarmWorkload:
        """Create a single task on a private overlay using a fresh sandbox ID."""
        task = self._task_template(sandbox_id, request)
        image = request.image
        assert image is not None  # Validated while constructing the task template.

        owner = {
            **self._owner(sandbox_id),
            SANDBOX_CREATED_AT_LABEL: datetime.now(timezone.utc).isoformat(),
        }
        if startup_deadline is not None:
            owner[_STARTUP_DEADLINE_LABEL] = _utc_timestamp(startup_deadline)
        name = self._name(sandbox_id)
        labels = {
            **(request.metadata or {}),
            **owner,
            _IMAGE_LABEL: image.uri,
        }
        if platforms := task["Placement"].get("Platforms"):
            labels[SANDBOX_PLATFORM_OS_LABEL] = platforms[0]["OS"]
            labels[SANDBOX_PLATFORM_ARCH_LABEL] = platforms[0]["Architecture"]
        if expires_at is not None:
            labels[SANDBOX_EXPIRES_AT_LABEL] = _utc_timestamp(expires_at)

        network_id = self._api.create_network(
            name,
            driver="overlay",
            scope="swarm",
            internal=True,
            attachable=True,
            check_duplicate=True,
            options={"encrypted": ""},
            labels=owner,
        )["Id"]
        task["Networks"] = [{"Target": network_id}]
        labels[_NETWORK_LABEL] = network_id
        try:
            service_id = self._api.create_service(
                task,
                name=name,
                labels=labels,
                mode=ServiceMode("replicated", replicas=1),
                endpoint_spec=EndpointSpec(mode="dnsrr"),
            )["ID"]
        except APIError as exc:
            # A timeout or server error may follow a committed create. Keep the labelled
            # network available for discovery and reconciliation in that case.
            if exc.status_code in (400, 401, 403, 404, 422):
                try:
                    self._remove_network(network_id)
                except Exception:
                    logger.exception(
                        f"Failed to clean up Swarm network {network_id} for {sandbox_id}"
                    )
            raise

        service = self._api.inspect_service(service_id)
        return self._decode_service(sandbox_id, service)

    def get(self, sandbox_id: UUID) -> SwarmWorkload | None:
        """Find the service by its exact deployment-scoped name and ownership labels."""
        try:
            service = self._api.inspect_service(self._name(sandbox_id))
        except NotFound:
            return None
        if not self._owns_service(sandbox_id, service):
            return None
        return self._decode_service(sandbox_id, service)

    def list_workloads(self) -> list[SwarmWorkload]:
        """List services belonging to this deployment."""
        services = self._api.services(filters={"label": f"{_DEPLOYMENT_LABEL}={self._deployment}"})
        workloads = []
        for service in services:
            spec = service.get("Spec", {})
            labels = spec.get("Labels") or {}
            sandbox_id = labels.get(SANDBOX_ID_LABEL)
            if sandbox_id is None or labels.get(_DEPLOYMENT_LABEL) != self._deployment:
                continue
            try:
                parsed_id = UUID(sandbox_id)
            except ValueError:
                continue
            if self._owns_service(parsed_id, service):
                workloads.append(self._decode_service(parsed_id, service))
        return workloads

    def observe_task(self, workload: SwarmWorkload) -> tuple[str, SwarmTask | None]:
        """Read the task phase and any address on the expected overlay."""
        tasks = [
            task
            for task in self._api.tasks(filters={"service": workload.service_id})
            if task.get("ServiceID") == workload.service_id
        ]
        running = [
            task
            for task in tasks
            if task.get("DesiredState") == "running"
            and task.get("Status", {}).get("State") == "running"
        ]
        if workload.task_id is not None:
            bound = next((task for task in tasks if task.get("ID") == workload.task_id), None)
            if bound is None:
                return "Failed", None
            if bound.get("Status", {}).get("State") == "complete":
                return "Terminated", None
            if len(running) != 1 or running[0].get("ID") != workload.task_id:
                return "Failed", None
        elif len(running) != 1:
            terminal = [
                task
                for task in tasks
                if task.get("Status", {}).get("State") in _TERMINAL_TASK_STATES
            ]
            if terminal and len(terminal) == len(tasks):
                last = max(terminal, key=lambda task: task.get("Version", {}).get("Index", 0))
                phase = "Terminated" if last["Status"]["State"] == "complete" else "Failed"
                return phase, None
            return "Pending", None

        task = running[0]
        task_id = task.get("ID")
        if not task_id:
            return "Pending", None
        for attachment in task.get("NetworksAttachments", []):
            if attachment.get("Network", {}).get("ID") != workload.network_id:
                continue
            for address in attachment.get("Addresses", []):
                try:
                    ip = ip_interface(address).ip
                except ValueError:
                    continue
                if isinstance(ip, IPv4Address):
                    return "Running", SwarmTask(task_id=task_id, address=ip)
        return "Pending", None

    def find_running_task(self, workload: SwarmWorkload) -> SwarmTask | None:
        """Return the addressable task, preserving a recorded task binding."""
        return self.observe_task(workload)[1]

    def bind_task(self, workload: SwarmWorkload, task: SwarmTask) -> None:
        """Persist the accepted task ID without changing its Swarm task template."""
        if workload.task_id == task.task_id:
            return
        if workload.task_id is not None or self.find_running_task(workload) != task:
            raise ValueError("Cannot bind a different or inactive Swarm sandbox task")
        self._update_labels(workload, {**workload.labels, _TASK_LABEL: task.task_id})

    def renew_expiration(self, workload: SwarmWorkload, expires_at: datetime) -> None:
        """Update expiration using the service version associated with this read."""
        self._update_labels(
            workload, {**workload.labels, SANDBOX_EXPIRES_AT_LABEL: _utc_timestamp(expires_at)}
        )

    def patch_metadata(self, workload: SwarmWorkload, patch: dict[str, str | None]) -> None:
        """Apply the lifecycle metadata patch without modifying runtime labels."""
        self._update_labels(
            workload, SandboxService._apply_metadata_patch(dict(workload.labels), patch)
        )

    def mark_stopping(self, workload: SwarmWorkload) -> None:
        """Persist the deletion intent before route withdrawal or resource removal."""
        if not workload.stopping:
            self._update_labels(workload, {**workload.labels, _STOPPING_LABEL: "true"})

    def list_networks(self) -> list[SwarmNetwork]:
        """Discover deployment-owned overlays, including interrupted provisions."""
        networks = self._api.networks(filters={"label": f"{_DEPLOYMENT_LABEL}={self._deployment}"})
        owned = []
        for network in networks:
            labels = network.get("Labels") or {}
            try:
                sandbox_id = UUID(labels[SANDBOX_ID_LABEL])
                created_at = datetime.fromisoformat(labels[SANDBOX_CREATED_AT_LABEL])
                deadline = labels.get(_STARTUP_DEADLINE_LABEL)
                startup_deadline = (
                    datetime.fromisoformat(deadline) if deadline is not None else None
                )
            except (KeyError, ValueError):
                continue
            if startup_deadline is not None and startup_deadline.utcoffset() is None:
                continue
            if created_at.utcoffset() is not None and self._owns_network(sandbox_id, network):
                owned.append(SwarmNetwork(sandbox_id, network["Id"], created_at, startup_deadline))
        return owned

    def delete(self, sandbox_id: UUID) -> bool:
        """Remove an owned service and return whether its overlays have drained."""
        workload = self.get(sandbox_id)
        if workload is not None:
            try:
                self._api.remove_service(workload.service_id)
            except NotFound:
                pass

        # The service may already be gone after an interrupted deletion.
        drained = True
        for network in self._api.networks(names=[self._name(sandbox_id)]):
            if self._owns_network(sandbox_id, network):
                try:
                    self._remove_network(network["Id"])
                except APIError as exc:
                    explanation = str(exc.explanation or "").lower()
                    if exc.status_code not in (400, 403, 409, 500) or not (
                        "is in use" in explanation or "has active endpoints" in explanation
                    ):
                        raise
                    drained = False
        return drained

    def _task_template(self, sandbox_id: UUID, request: CreateSandboxRequest) -> TaskTemplate:
        image = request.image
        if image is None or not request.entrypoint:
            raise _invalid("Swarm requires an image and entrypoint")
        if image.auth is not None:
            raise _invalid("Swarm uses operator-configured prepared image registry credentials")
        if (
            request.volumes
            or request.network_policy is not None
            or request.credential_proxy is not None
        ):
            raise _invalid("Swarm does not support volumes, networkPolicy, or credentialProxy")
        if request.lifecycle is not None or request.extensions:
            raise _invalid("Swarm does not support lifecycle policies or runtime extensions")

        prepared_image = self._images.get(image.uri)
        if prepared_image is None:
            raise _invalid("Image is missing from the Swarm prepared image catalog")
        ensure_metadata_labels(request.metadata)
        env = {}
        for key, value in (request.env or {}).items():
            if not _ENV_NAME.fullmatch(key) or key.upper().startswith(("EXECD", "OPENSANDBOX_")):
                raise _invalid(f"Invalid or reserved Swarm environment variable {key!r}")
            if value is not None:
                env[key] = value
        env["OPENSANDBOX_ID"] = str(sandbox_id)
        if self._execd_run_as_init:
            env["EXECD_INIT"] = "1"
        if self._execd_isolation_config is not None:
            env["EXECD_ISOLATION_CONFIG"] = self._execd_isolation_config

        placement = Placement(constraints=list(self._constraints))
        if request.platform is not None:
            platform = request.platform.model_copy()
            ensure_platform_valid(platform)
            if platform.os != "linux":
                raise _invalid("Swarm requires a Linux image platform")
            placement["Platforms"] = [{"Architecture": platform.arch, "OS": platform.os}]

        limits = _quantities(
            request.resource_limits.root if request.resource_limits else {}, "resourceLimits"
        )
        reservations = (
            _quantities(request.resource_requests.root, "resourceRequests")
            if request.resource_requests is not None
            else limits.copy()
        )
        for name, reserved in reservations.items():
            if name in limits and reserved > limits[name]:
                raise _invalid(f"Swarm reservation for {name} exceeds its resource limit")

        return TaskTemplate(
            container_spec=ContainerSpec(
                prepared_image,
                command=[_BOOTSTRAP],
                args=request.entrypoint,
                env=env,
                cap_drop=["NET_ADMIN", "NET_RAW"],
            ),
            resources=Resources(
                cpu_limit=limits.get("NanoCPUs"),
                mem_limit=limits.get("MemoryBytes"),
                cpu_reservation=reservations.get("NanoCPUs"),
                mem_reservation=reservations.get("MemoryBytes"),
            ),
            placement=placement,
            restart_policy=RestartPolicy(condition="none"),
        )

    def _owner(self, sandbox_id: UUID) -> dict[str, str]:
        return {_DEPLOYMENT_LABEL: self._deployment, SANDBOX_ID_LABEL: str(sandbox_id)}

    def _name(self, sandbox_id: UUID) -> str:
        return f"osb-{self._deployment}-{sandbox_id.hex}"

    def _owns_service(self, sandbox_id: UUID, service: dict) -> bool:
        spec = service.get("Spec", {})
        labels = spec.get("Labels") or {}
        return spec.get("Name") == self._name(sandbox_id) and all(
            labels.get(key) == value for key, value in self._owner(sandbox_id).items()
        )

    def _owns_network(self, sandbox_id: UUID, network: dict) -> bool:
        labels = network.get("Labels") or {}
        return (
            network.get("Name") == self._name(sandbox_id)
            and network.get("Scope") == "swarm"
            and network.get("Driver") == "overlay"
            and all(labels.get(key) == value for key, value in self._owner(sandbox_id).items())
        )

    def _decode_service(self, sandbox_id: UUID, service: dict) -> SwarmWorkload:
        if not self._owns_service(sandbox_id, service):
            raise ValueError("Swarm service ownership does not match the sandbox")
        labels = service["Spec"]["Labels"]
        container = service["Spec"].get("TaskTemplate", {}).get("ContainerSpec", {})
        return SwarmWorkload(
            sandbox_id=sandbox_id,
            service_id=service["ID"],
            network_id=labels[_NETWORK_LABEL],
            version=service["Version"]["Index"],
            labels=labels,
            entrypoint=tuple(container.get("Args") or ()),
            service_spec=service["Spec"],
        )

    def _remove_network(self, network_id: str) -> None:
        try:
            self._api.remove_network(network_id)
        except NotFound:
            pass

    def close(self) -> None:
        self._api.close()

    def _update_labels(self, workload: SwarmWorkload, labels: dict[str, str]) -> None:
        # docker-py's fetch_current_spec inserts daemon defaults. Swarm can see
        # the modified task specification as a rolling update and replace the task.
        spec = workload.service_spec
        self._api.update_service(
            workload.service_id,
            workload.version,
            task_template=spec["TaskTemplate"],
            name=spec["Name"],
            labels=labels,
            mode=spec["Mode"],
            endpoint_spec=spec.get("EndpointSpec"),
            update_config=spec.get("UpdateConfig"),
            rollback_config=spec.get("RollbackConfig"),
        )


def _quantities(values: Mapping[str, str], field: str) -> dict[str, int]:
    quantities = {}
    parsers = {"cpu": ("NanoCPUs", parse_nano_cpus), "memory": ("MemoryBytes", parse_memory_limit)}
    for key, value in values.items():
        parser = parsers.get(key)
        if parser is None:
            raise _invalid(f"Swarm does not support {field}.{key}")
        name, parse = parser
        amount = parse(value)
        if amount is None or not 0 < amount <= (1 << 63) - 1:
            raise _invalid(f"Invalid {field}.{key} for Swarm")
        quantities[name] = amount
    return quantities


def _utc_timestamp(value: datetime) -> str:
    if value.utcoffset() is None:
        raise ValueError("Swarm expiration requires a timezone-aware timestamp")
    return value.astimezone(timezone.utc).isoformat()


def _invalid(message: str) -> HTTPException:
    return HTTPException(
        status_code=400, detail={"code": SandboxErrorCodes.INVALID_PARAMETER, "message": message}
    )
