from __future__ import annotations

import subprocess
import time
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

from szejo import sandbox as sandbox_mod


class FakeRunner:
    def __init__(self, exec_delay: float = 0.0) -> None:
        self.records: dict[str, sandbox_mod.SandboxRecord] = {}
        self.created: list[tuple[str, sandbox_mod.SandboxSpec]] = []
        self.exec_delay = exec_delay
        self.subprocess = SimpleNamespace(
            run=self.run,
            DEVNULL=subprocess.DEVNULL,
            TimeoutExpired=subprocess.TimeoutExpired,
            CompletedProcess=subprocess.CompletedProcess,
        )

    def add(self, sandbox_id: str) -> None:
        self.records[sandbox_id] = sandbox_mod.SandboxRecord(
            id=sandbox_id,
            name=sandbox_mod.container_name(sandbox_id),
            role=sandbox_mod.ROLE_ACTIVE,
            state=sandbox_mod.SandboxState.RUNNING,
            status="running",
            image="busybox:1.37.0",
            touched_at=datetime.now(UTC),
        )

    def create(self, spec: sandbox_mod.SandboxSpec, _paths: Any, sandbox_id: str, **_: Any) -> None:
        self.created.append((sandbox_id, spec))
        self.add(sandbox_id)

    def inspect(self, *_: Any) -> list[sandbox_mod.SandboxRecord]:
        return [self.records[key] for key in sorted(self.records)]

    def docker(self, args: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        if args[:2] == ["rm", "-f"]:
            for key, item in list(self.records.items()):
                if item.name == args[2]:
                    del self.records[key]
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    def run(self, args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        if args[:2] == ["docker", "exec"] and kwargs.get("capture_output"):
            if self.exec_delay:
                time.sleep(self.exec_delay)
            argv = args[args.index("-w") + 3 :]
            out = f"fake runner, no container: {' '.join(argv)}\n".encode()
            return subprocess.CompletedProcess(args=args, returncode=0, stdout=out, stderr=b"")
        return subprocess.CompletedProcess(args=args, returncode=0)

    def install(self, setattr_: Any) -> FakeRunner:
        setattr_(sandbox_mod, "_docker", self.docker)
        setattr_(sandbox_mod, "_require_docker", lambda: None)
        setattr_(sandbox_mod, "_inspect_records", self.inspect)
        setattr_(sandbox_mod, "_create_container", self.create)
        setattr_(sandbox_mod, "refresh_touch", lambda *_a, **_k: None)
        setattr_(sandbox_mod, "_remove_proxy_and_network", lambda *_a: None)
        setattr_(sandbox_mod, "subprocess", self.subprocess)
        return self
