"""Web application security MCP tools (ffuf, sqlmap, nikto)."""

from __future__ import annotations

import asyncio
import shlex

from fastmcp import FastMCP, Context

web = FastMCP("WebTools")


@web.tool(tags={"web", "fuzzing"})
async def ffuf_fuzz(
    url: str,
    wordlist: str = "/usr/share/wordlists/dirb/common.txt",
    extensions: str = "",
    ctx: Context | None = None,
) -> dict:
    """Directory and file fuzzing with ffuf.

    Args:
        url: Base URL to fuzz (FUZZ keyword appended automatically).
        wordlist: Path to wordlist file.
        extensions: Comma-separated file extensions to append (e.g. '.php,.html').
    """
    cmd = [
        "ffuf", "-u", f"{url}/FUZZ", "-w", wordlist,
        "-o", "/dev/stdout", "-of", "json", "-s",
    ]
    if extensions:
        cmd.extend(["-e", extensions])

    if ctx:
        await ctx.info(f"Fuzzing {url} with {wordlist}")

    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=580)
    return {"raw_json": stdout.decode(), "tool": "ffuf", "target": url}


@web.tool(tags={"web", "sqli"})
async def sqlmap_test(
    url: str,
    forms: bool = True,
    level: int = 3,
    ctx: Context | None = None,
) -> dict:
    """Test for SQL injection with sqlmap.

    Args:
        url: URL with parameters to test for SQL injection.
        forms: Whether to parse and test forms on the page.
        level: Testing level (1-5), higher = more tests.
    """
    cmd = [
        "sqlmap", "-u", url, "--batch",
        "--level", str(level),
        "--output-dir=/tmp/sqlmap_out",
    ]
    if forms:
        cmd.append("--forms")

    if ctx:
        await ctx.info(f"Testing {url} for SQLi at level {level}")

    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=880)
    return {
        "stdout": stdout.decode(),
        "stderr": stderr.decode(),
        "returncode": proc.returncode,
        "tool": "sqlmap",
    }


@web.tool(tags={"web", "scanning"})
async def nikto_scan(
    host: str,
    port: int = 80,
    ssl: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Run Nikto web server scanner.

    Args:
        host: Target hostname or IP.
        port: Target port.
        ssl: Enable SSL/TLS.
    """
    cmd = ["nikto", "-h", host, "-p", str(port), "-Format", "json", "-output", "-"]
    if ssl:
        cmd.append("-ssl")

    if ctx:
        await ctx.info(f"Nikto scanning {host}:{port}")

    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=580)
    return {
        "stdout": stdout.decode(),
        "stderr": stderr.decode(),
        "returncode": proc.returncode,
        "tool": "nikto",
        "target": f"{host}:{port}",
    }
