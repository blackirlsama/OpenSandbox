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
import logging
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Iterator, NoReturn, Protocol
from uuid import UUID
from weakref import WeakValueDictionary

from docker.errors import APIError, DockerException
from fastapi import HTTPException
from requests.exceptions import RequestException
from starlette.concurrency import run_in_threadpool

from opensandbox_server.api.schema import (
    CreateSandboxRequest,
    CreateSandboxResponse,
    Endpoint,
    ImageSpec,
    ListSandboxesRequest,
    ListSandboxesResponse,
    PatchSandboxMetadataRequest,
    RenewSandboxExpirationRequest,
    RenewSandboxExpirationResponse,
    Sandbox,
    SandboxStatus,
)
from opensandbox_server.services.constants import SandboxErrorCodes
from opensandbox_server.services.diagnostics import DiagnosticContext, DiagnosticResult
from opensandbox_server.services.extension_service import ExtensionService
from opensandbox_server.services.helpers import build_list_sandboxes_response
from opensandbox_server.services.sandbox_service import SandboxService
from opensandbox_server.services.swarm.workloads import SwarmTask, SwarmWorkload, SwarmWorkloads
from opensandbox_server.services.validators import (
    calculate_expiration_or_raise,
    ensure_future_expiration,
    ensure_timeout_within_limit,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SwarmUpstream:
    url: str
    relay_token: str
    access_token: str


class SwarmGateway(Protocol):
    """Trusted gateway operations. Upstream dials must be isolated to the workload overlay."""

    def is_ready(self, workload: SwarmWorkload, task: SwarmTask) -> bool:
        """Probe a candidate task's execd on the private overlay."""
        ...

    def endpoint(self, workload: SwarmWorkload, port: int, expires: int | None) -> Endpoint:
        """Format an authenticated locator whose upstream is resolved at request time."""
        ...

    def detach(self, network_id: str) -> None:
        """Revoke and drain routes for this overlay, including on repeated calls."""
        ...

    def authorize_resolver(self, credentials: str) -> bool: ...

    def upstream(self, workload: SwarmWorkload, task: SwarmTask, port: int) -> SwarmUpstream: ...

    def close(self) -> None: ...


class SwarmSandboxService(SandboxService, ExtensionService):
    """Lifecycle backend for a single writer, using Swarm objects for durable state."""

    def __init__(
        self,
        workloads: SwarmWorkloads,
        gateway: SwarmGateway,
        *,
        max_timeout_seconds: int | None = None,
        startup_timeout: timedelta = timedelta(minutes=2),
        reconcile_interval: float = 5,
    ) -> None:
        if startup_timeout <= timedelta(0) or reconcile_interval <= 0:
            raise ValueError("Swarm startup timeout and reconciliation interval must be positive")
        self._workloads = workloads
        self._gateway = gateway
        self._max_timeout_seconds = max_timeout_seconds
        self._startup_timeout = startup_timeout
        self._reconcile_interval = reconcile_interval
        self._locks_guard = Lock()
        self._locks = WeakValueDictionary()
        self._pending_cleanup: set[UUID] = set()
        self._stop = asyncio.Event()
        self._reconciler: asyncio.Task[None] | None = None

    async def start(self) -> None:
        """Start periodic reconciliation of durable service and network state."""
        if self._reconciler is None:
            self._stop.clear()
            self._reconciler = asyncio.create_task(self._reconcile_until_stopped())

    async def aclose(self) -> None:
        """Wait for any active reconciliation sweep before releasing the service."""
        if self._reconciler is not None:
            self._stop.set()
            await self._reconciler
            self._reconciler = None
        await run_in_threadpool(self._gateway.close)
        await run_in_threadpool(self._workloads.close)

    async def create_sandbox(self, request: CreateSandboxRequest) -> CreateSandboxResponse:
        """Submit a sandbox for scheduling without blocking the request event loop."""
        return await run_in_threadpool(self._create, request)

    def _create(self, request: CreateSandboxRequest) -> CreateSandboxResponse:
        sandbox_id = UUID(self.generate_sandbox_id())
        ensure_timeout_within_limit(request.timeout, self._max_timeout_seconds)
        now = datetime.now(timezone.utc)
        expires_at = (
            calculate_expiration_or_raise(now, request.timeout)
            if request.timeout is not None
            else None
        )
        with self._lock(sandbox_id), _manager_errors():
            workload = self._workloads.create(
                sandbox_id,
                request,
                expires_at=expires_at,
                startup_deadline=now + self._startup_timeout,
            )
        return CreateSandboxResponse(
            id=str(sandbox_id),
            status=SandboxStatus.model_validate({"state": "Pending"}),
            metadata=request.metadata,
            extensions=None,
            platform=workload.platform,
            created_at=workload.created_at,
            expires_at=workload.expires_at,
            entrypoint=list(workload.entrypoint),
        )

    def get_sandbox(self, sandbox_id: str) -> Sandbox:
        parsed_id = _parse_id(sandbox_id)
        with self._lock(parsed_id), _manager_errors():
            return self._sandbox(self._get(parsed_id))

    def list_sandboxes(self, request: ListSandboxesRequest) -> ListSandboxesResponse:
        with _manager_errors():
            sandboxes = []
            for workload in self._workloads.list_workloads():
                with self._lock(workload.sandbox_id):
                    current = self._workloads.get(workload.sandbox_id)
                    if current is not None:
                        sandboxes.append(self._sandbox(current))
        return build_list_sandboxes_response(sandboxes, request)

    def delete_sandbox(self, sandbox_id: str) -> None:
        parsed_id = _parse_id(sandbox_id)
        with self._lock(parsed_id), _manager_errors():
            self._delete(self._get(parsed_id))

    def pause_sandbox(self, sandbox_id: str) -> None:
        self._reject_operation(sandbox_id, "pause", 409)

    def resume_sandbox(self, sandbox_id: str) -> None:
        self._reject_operation(sandbox_id, "resume", 409)

    def renew_expiration(
        self, sandbox_id: str, request: RenewSandboxExpirationRequest
    ) -> RenewSandboxExpirationResponse:
        parsed_id = _parse_id(sandbox_id)
        with self._lock(parsed_id), _manager_errors():
            workload = self._get(parsed_id)
            if workload.expires_at is None or _stopping(workload):
                raise _error(409, SandboxErrorCodes.INVALID_EXPIRATION, "Sandbox cannot be renewed")
            expires_at = ensure_future_expiration(request.expires_at)
            self._workloads.renew_expiration(workload, expires_at)
        return RenewSandboxExpirationResponse(expires_at=expires_at)

    def patch_sandbox_metadata(
        self, sandbox_id: str, patch: PatchSandboxMetadataRequest
    ) -> Sandbox:
        parsed_id = _parse_id(sandbox_id)
        with self._lock(parsed_id), _manager_errors():
            current = self._get(parsed_id)
            if _stopping(current):
                raise _error(409, "SWARM::SANDBOX_STOPPING", "Sandbox is stopping")
            self._workloads.patch_metadata(current, patch)
            return self._sandbox(self._get(parsed_id))

    def get_endpoint(
        self,
        sandbox_id: str,
        port: int,
        resolve_internal: bool = False,
        expires: int | None = None,
        use_proxy_host: bool = False,
    ) -> Endpoint:
        self.validate_port(port)
        if resolve_internal or use_proxy_host:
            raise _error(
                400, SandboxErrorCodes.API_NOT_SUPPORTED, "Swarm uses authenticated gateway routes"
            )
        if (
            expires is not None
            and not int(datetime.now(timezone.utc).timestamp()) < expires < 2**64
        ):
            raise _error(
                400, SandboxErrorCodes.INVALID_PARAMETER, "Invalid signed route expiration"
            )
        parsed_id = _parse_id(sandbox_id)
        with self._lock(parsed_id), _manager_errors():
            workload = self._get(parsed_id)
            if _stopping(workload):
                raise _not_found()
            return self._gateway.endpoint(workload, port, expires)

    def resolve_upstream(self, credentials: str, sandbox_id: str, port: int) -> SwarmUpstream:
        """Resolve an authenticated gateway request against current Swarm state."""
        if not self._gateway.authorize_resolver(credentials):
            raise _error(401, "SWARM::RESOLVER_UNAUTHORIZED", "Invalid resolver credentials")
        self.validate_port(port)
        parsed_id = _parse_id(sandbox_id)
        with self._lock(parsed_id), _manager_errors():
            workload, task = self._resolve_bound(parsed_id)
            return self._gateway.upstream(workload, task, port)

    def _resolve_bound(self, sandbox_id: UUID) -> tuple[SwarmWorkload, SwarmTask]:
        workload = self._get(sandbox_id)
        task = (
            self._workloads.find_running_task(workload)
            if workload.task_id and not _stopping(workload)
            else None
        )
        if task is None or _stopping(workload):
            raise _error(409, "SWARM::SANDBOX_NOT_RUNNING", "Sandbox has no ready Swarm task")
        return workload, task

    def get_access_renew_extend_seconds(self, sandbox_id: str) -> None:
        return None

    def get_sandbox_diagnostic_context(self, sandbox_id: str) -> DiagnosticContext:
        with _manager_errors():
            workload = self._get(_parse_id(sandbox_id))
        return DiagnosticContext(
            sandboxId=sandbox_id,
            state=None,
            backendType="swarm",
            backendIdentifiers={"serviceId": workload.service_id},
        )

    def get_sandbox_logs(self, sandbox_id: str, tail: int = 100) -> str:
        self._reject_operation(sandbox_id, "logs", 501)

    def get_sandbox_events(self, sandbox_id: str, limit: int = 50) -> str:
        self._reject_operation(sandbox_id, "events", 501)

    def get_sandbox_log_diagnostics(self, sandbox_id: str, scope: str) -> DiagnosticResult:
        self._reject_operation(sandbox_id, "log diagnostics", 501)

    def get_sandbox_event_diagnostics(self, sandbox_id: str, scope: str) -> DiagnosticResult:
        self._reject_operation(sandbox_id, "event diagnostics", 501)

    def reconcile_once(self) -> None:
        """Recover in-flight startup and cleanup from manager state."""
        with self._locks_guard:
            pending_cleanup = tuple(self._pending_cleanup)
        for sandbox_id in pending_cleanup:
            try:
                with self._lock(sandbox_id):
                    self._remove_workload(sandbox_id)
            except (DockerException, RequestException, HTTPException):
                logger.exception(f"Failed to remove Swarm overlay for sandbox {sandbox_id}")

        for workload in self._workloads.list_workloads():
            sandbox_id = workload.sandbox_id
            try:
                with self._lock(sandbox_id):
                    current = self._workloads.get(sandbox_id)
                    if current is not None:
                        self._reconcile_service(current)
            except (DockerException, RequestException, HTTPException):
                logger.exception(f"Failed to reconcile Swarm sandbox {sandbox_id}")

        for network in self._workloads.list_networks():
            deadline = network.startup_deadline or network.created_at + self._startup_timeout
            if datetime.now(timezone.utc) < deadline:
                continue
            try:
                with self._lock(network.sandbox_id):
                    if self._workloads.get(network.sandbox_id) is None:
                        self._gateway.detach(network.network_id)
                        self._remove_workload(network.sandbox_id)
            except (DockerException, RequestException, HTTPException):
                logger.exception(f"Failed to reconcile Swarm overlay {network.network_id}")

    async def _reconcile_until_stopped(self) -> None:
        while not self._stop.is_set():
            try:
                await run_in_threadpool(self.reconcile_once)
            except Exception:
                logger.exception("Swarm reconciliation failed")
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self._reconcile_interval)
            except asyncio.TimeoutError:
                continue

    def _reconcile_service(self, workload: SwarmWorkload) -> None:
        if _stopping(workload):
            self._delete(workload)
        elif workload.task_id is None:
            if self._startup_expired(workload):
                self._delete(workload)
            else:
                self._observe(workload)

    def _observe(self, workload: SwarmWorkload) -> tuple[str, SwarmTask | None]:
        if _stopping(workload):
            return "Stopping", None
        if workload.task_id is None and self._startup_expired(workload):
            return "Failed", None
        state, task = self._workloads.observe_task(workload)
        if task is not None and workload.task_id is None:
            if not self._gateway.is_ready(workload, task) or self._startup_expired(workload):
                return "Pending", None
            if _stopping(workload):
                return "Stopping", None
            self._workloads.bind_task(workload, task)
        return state, task

    def _startup_expired(self, workload: SwarmWorkload) -> bool:
        deadline = workload.startup_deadline or workload.created_at + self._startup_timeout
        return datetime.now(timezone.utc) >= deadline

    def _delete(self, workload: SwarmWorkload) -> None:
        self._workloads.mark_stopping(workload)
        self._gateway.detach(workload.network_id)
        self._remove_workload(workload.sandbox_id)

    def _remove_workload(self, sandbox_id: UUID) -> None:
        drained = self._workloads.delete(sandbox_id)
        with self._locks_guard:
            if drained:
                self._pending_cleanup.discard(sandbox_id)
            else:
                self._pending_cleanup.add(sandbox_id)

    def _sandbox(self, workload: SwarmWorkload) -> Sandbox:
        state, _ = self._observe(workload)
        return Sandbox(
            id=str(workload.sandbox_id),
            status=SandboxStatus.model_validate({"state": state}),
            image=ImageSpec(uri=workload.image, auth=None),
            snapshot_id=None,
            extensions=None,
            allocation=None,
            metadata={
                key: value
                for key, value in workload.labels.items()
                if not self._is_system_label(key)
            },
            platform=workload.platform,
            created_at=workload.created_at,
            expires_at=workload.expires_at,
            entrypoint=list(workload.entrypoint),
        )

    def _get(self, sandbox_id: UUID) -> SwarmWorkload:
        workload = self._workloads.get(sandbox_id)
        if workload is None:
            raise _not_found()
        return workload

    def _reject_operation(self, sandbox_id: str, feature: str, status: int) -> NoReturn:
        with _manager_errors():
            self._get(_parse_id(sandbox_id))
        raise _error(
            status, SandboxErrorCodes.API_NOT_SUPPORTED, f"Swarm does not support {feature}"
        )

    @contextmanager
    def _lock(self, sandbox_id: UUID) -> Iterator[None]:
        with self._locks_guard:
            lock = self._locks.get(sandbox_id)
            if lock is None:
                lock = Lock()
                self._locks[sandbox_id] = lock
        with lock:
            yield


def _stopping(workload: SwarmWorkload) -> bool:
    expires_at = workload.expires_at
    return workload.stopping or (
        expires_at is not None and expires_at <= datetime.now(timezone.utc)
    )


def _parse_id(sandbox_id: str) -> UUID:
    try:
        parsed = UUID(sandbox_id)
    except ValueError:
        raise _not_found() from None
    if str(parsed) != sandbox_id:
        raise _not_found()
    return parsed


def _not_found() -> HTTPException:
    return _error(404, "SWARM::SANDBOX_NOT_FOUND", "Swarm sandbox not found")


def _error(status: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": code, "message": message})


@contextmanager
def _manager_errors() -> Iterator[None]:
    try:
        yield
    except APIError as exc:
        if exc.status_code == 409 or "update out of sequence" in str(exc.explanation).lower():
            raise _error(
                409, "SWARM::CONFLICT", "Swarm operation conflicted with current state"
            ) from exc
        logger.warning(f"Swarm manager API operation failed with status {exc.status_code}")
        raise _error(503, "SWARM::MANAGER_UNAVAILABLE", "Swarm manager operation failed") from exc
    except (DockerException, RequestException) as exc:
        logger.warning(f"Swarm manager request failed: {type(exc).__name__}")
        raise _error(503, "SWARM::MANAGER_UNAVAILABLE", "Swarm manager operation failed") from exc
