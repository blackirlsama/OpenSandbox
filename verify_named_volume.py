"""Verify a local Docker volume backed by a custom directory."""

import asyncio
import os
from contextlib import ExitStack
from uuid import uuid4

import docker
from docker.utils import version_gte

from opensandbox_server.api.schema import CreateSandboxRequest
from opensandbox_server.config import AppConfig
from opensandbox_server.services.docker.docker_service import DockerSandboxService


async def verify() -> None:
    image = "ubuntu:24.04"
    execd_image = os.environ.get("EXECD_IMAGE", "opensandbox/execd:release-1.3.0")
    config = AppConfig.model_validate(
        {
            "runtime": {"type": "docker", "execd_image": execd_image},
            "docker": {"network_mode": "bridge", "publish_host": "127.0.0.1"},
        }
    )
    prefix = f"opensandbox-1020-{uuid4().hex[:8]}"
    with ExitStack() as cleanup:
        client = docker.from_env()
        cleanup.callback(client.close)
        engine = client.version()
        print(f"Docker {engine['Version']} (API {engine['ApiVersion']}, {engine['Os']})")
        assert engine["Os"] == "linux" and version_gte(engine["ApiVersion"], "1.45")
        client.images.pull(image)
        client.images.pull(execd_image)

        backing_volume = client.volumes.create(name=f"{prefix}-backing", driver="local")
        cleanup.callback(backing_volume.remove)
        device = backing_volume.attrs["Mountpoint"]
        client.containers.run(
            image,
            ["sh", "-ec", "mkdir -p /data/datasets/train; echo marker-1020 > /data/datasets/train/marker"],
            volumes={backing_volume.name: {"bind": "/data", "mode": "rw"}},
            remove=True,
        )
        custom_volume = client.volumes.create(
            name=f"{prefix}-custom",
            driver="local",
            driver_opts={"type": "none", "o": "bind", "device": device},
        )
        cleanup.callback(custom_volume.remove)

        service = DockerSandboxService(config=config)
        cleanup.callback(service.docker_client.close)
        request = CreateSandboxRequest.model_validate(
            {
                "image": {"uri": image},
                "timeout": 120,
                "resourceLimits": {},
                "entrypoint": ["sleep", "120"],
                "volumes": [
                    {
                        "name": name,
                        "pvc": {"claimName": custom_volume.name},
                        "mountPath": f"/mnt/{name}",
                        "subPath": "datasets/train",
                        "readOnly": read_only,
                    }
                    for name, read_only in [("read-write", False), ("read-only", True)]
                ],
            }
        )
        sandbox = await service.create_sandbox(request)
        cleanup.callback(service.delete_sandbox, sandbox.id)
        container = service._get_container_by_sandbox_id(sandbox.id)
        for name in ("read-only", "read-write"):
            result = container.exec_run(["cat", f"/mnt/{name}/marker"])
            assert result.exit_code == 0 and result.output.strip() == b"marker-1020", result

        wrote = container.exec_run(["sh", "-ec", "echo writable > /mnt/read-write/new-file"])
        assert wrote.exit_code == 0, wrote
        shared = container.exec_run(["cat", "/mnt/read-only/new-file"])
        assert shared.exit_code == 0 and shared.output.strip() == b"writable", shared
        readonly = container.exec_run(["sh", "-ec", "echo blocked > /mnt/read-only/no-write"])
        assert readonly.exit_code != 0 and b"Read-only file system" in readonly.output, readonly

        print("Passed custom volume subPath read, write, shared data, and read-only checks.")


if __name__ == "__main__":
    asyncio.run(verify())
