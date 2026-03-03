"""Async subprocess manager with concurrency control and retry."""

from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass


@dataclass
class ToolResult:
    """Result from a subprocess tool execution."""

    tool: str
    target: str
    stdout: str
    stderr: str
    returncode: int
    duration: float
    timed_out: bool = False


class SubprocessRunner:
    """Async subprocess manager with semaphore-based concurrency limiting."""

    def __init__(self, max_concurrent: int = 10, default_timeout: int = 600):
        self.semaphore = asyncio.Semaphore(max_concurrent)
        self.default_timeout = default_timeout
        self.active_processes: dict[str, asyncio.subprocess.Process] = {}

    async def run(
        self,
        command: str | list[str],
        tool_name: str = "",
        target: str = "",
        timeout: int | None = None,
        retries: int = 2,
    ) -> ToolResult:
        timeout = timeout or self.default_timeout
        proc_key = f"{tool_name}-{target}"

        for attempt in range(retries + 1):
            async with self.semaphore:
                start = time.monotonic()
                try:
                    if isinstance(command, str):
                        proc = await asyncio.create_subprocess_shell(
                            command,
                            stdout=asyncio.subprocess.PIPE,
                            stderr=asyncio.subprocess.PIPE,
                        )
                    else:
                        proc = await asyncio.create_subprocess_exec(
                            *command,
                            stdout=asyncio.subprocess.PIPE,
                            stderr=asyncio.subprocess.PIPE,
                        )

                    self.active_processes[proc_key] = proc
                    stdout, stderr = await asyncio.wait_for(
                        proc.communicate(), timeout=timeout
                    )
                    duration = time.monotonic() - start
                    self.active_processes.pop(proc_key, None)

                    if proc.returncode == 0 or attempt == retries:
                        return ToolResult(
                            tool=tool_name,
                            target=target,
                            stdout=stdout.decode(errors="replace"),
                            stderr=stderr.decode(errors="replace"),
                            returncode=proc.returncode,
                            duration=duration,
                        )

                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.communicate()
                    self.active_processes.pop(proc_key, None)
                    if attempt == retries:
                        return ToolResult(
                            tool=tool_name,
                            target=target,
                            stdout="",
                            stderr="Timeout exceeded",
                            returncode=-1,
                            duration=timeout,
                            timed_out=True,
                        )

                except FileNotFoundError:
                    return ToolResult(
                        tool=tool_name,
                        target=target,
                        stdout="",
                        stderr=f"Tool not found: {command}",
                        returncode=-2,
                        duration=0,
                    )

            # Exponential backoff between retries
            await asyncio.sleep(2**attempt + random.uniform(0, 1))

        # Should not reach here, but satisfy type checker
        return ToolResult(
            tool=tool_name, target=target, stdout="", stderr="Max retries exceeded",
            returncode=-3, duration=0,
        )

    async def cancel_all(self) -> None:
        for key, proc in list(self.active_processes.items()):
            proc.kill()
            self.active_processes.pop(key, None)
