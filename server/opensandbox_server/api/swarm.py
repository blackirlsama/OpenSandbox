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

from typing import Annotated

from fastapi import APIRouter, Header, Response

from opensandbox_server.services.constants import SWARM_RESOLVER_HEADER, SWARM_RESOLVER_PATH
from opensandbox_server.services.swarm.service import SwarmSandboxService, SwarmUpstream


def swarm_router(service: SwarmSandboxService) -> APIRouter:
    router = APIRouter()

    @router.get(SWARM_RESOLVER_PATH, include_in_schema=False)
    def resolve(
        response: Response,
        sandbox_id: str,
        port: int,
        credentials: Annotated[str, Header(alias=SWARM_RESOLVER_HEADER)] = "",
    ) -> SwarmUpstream:
        response.headers["Cache-Control"] = "no-store"
        return service.resolve_upstream(credentials, sandbox_id, port)

    return router
