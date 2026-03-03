"""Binary analysis and reverse engineering MCP tools."""

from __future__ import annotations

import asyncio
import shlex

from fastmcp import FastMCP, Context

binary = FastMCP("BinaryTools")


@binary.tool(tags={"binary", "analysis"})
async def checksec_binary(
    filepath: str,
    ctx: Context | None = None,
) -> dict:
    """Check binary security mitigations (NX, PIE, RELRO, canary, etc.).

    Args:
        filepath: Path to the binary file.
    """
    proc = await asyncio.create_subprocess_exec(
        "checksec", "--file", filepath, "--format", "json",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)
    return {
        "stdout": stdout.decode(),
        "stderr": stderr.decode(),
        "returncode": proc.returncode,
        "tool": "checksec",
        "filepath": filepath,
    }


@binary.tool(tags={"binary", "strings"})
async def strings_extract(
    filepath: str,
    min_length: int = 4,
    ctx: Context | None = None,
) -> dict:
    """Extract printable strings from a binary file.

    Args:
        filepath: Path to the binary file.
        min_length: Minimum string length to extract.
    """
    proc = await asyncio.create_subprocess_exec(
        "strings", "-n", str(min_length), filepath,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=60)
    lines = stdout.decode(errors="replace").splitlines()
    return {
        "strings": lines[:500],  # Limit output
        "total_count": len(lines),
        "tool": "strings",
        "filepath": filepath,
    }


@binary.tool(tags={"binary", "disassembly"})
async def objdump_disassemble(
    filepath: str,
    section: str = ".text",
    ctx: Context | None = None,
) -> dict:
    """Disassemble a binary section using objdump.

    Args:
        filepath: Path to the binary file.
        section: Section to disassemble (e.g. '.text', '.plt').
    """
    proc = await asyncio.create_subprocess_exec(
        "objdump", "-d", "-j", section, filepath,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=60)
    output = stdout.decode(errors="replace")
    # Truncate very large disassembly output
    lines = output.splitlines()
    truncated = len(lines) > 2000
    return {
        "disassembly": "\n".join(lines[:2000]),
        "truncated": truncated,
        "total_lines": len(lines),
        "tool": "objdump",
        "filepath": filepath,
        "section": section,
    }
