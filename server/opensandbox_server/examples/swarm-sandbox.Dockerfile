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

ARG EXECD_IMAGE=opensandbox/execd:latest
ARG SANDBOX_IMAGE=python:3.12-slim
FROM ${EXECD_IMAGE} AS execd
FROM ${SANDBOX_IMAGE}

COPY --from=execd --chown=0:0 --chmod=0755 /execd /bootstrap.sh /opt/opensandbox/
COPY --from=execd --chown=0:0 --chmod=0755 /opt/opensandbox/opensandbox-launcher /opt/opensandbox/opensandbox-session-gate /opt/opensandbox/
COPY --from=execd --chown=0:0 --chmod=0755 /usr/local/bin/bwrap /opt/opensandbox/bwrap
