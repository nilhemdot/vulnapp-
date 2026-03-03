"""Authentication and password testing MCP tools."""

from __future__ import annotations

import asyncio
import shlex

from fastmcp import FastMCP, Context

auth = FastMCP("AuthTools")


@auth.tool(tags={"auth", "bruteforce"})
async def hydra_attack(
    target: str,
    service: str = "ssh",
    username: str | None = None,
    userlist: str | None = None,
    passlist: str = "/usr/share/wordlists/rockyou.txt",
    port: int | None = None,
    ctx: Context | None = None,
) -> dict:
    """Run Hydra password attack against a service.

    Args:
        target: Target host or IP.
        service: Service to attack (ssh, ftp, rdp, http-form-post, etc.).
        username: Single username to test.
        userlist: Path to username list file.
        passlist: Path to password list file.
        port: Custom port (uses default service port if not specified).
    """
    cmd = ["hydra"]
    if username:
        cmd.extend(["-l", username])
    elif userlist:
        cmd.extend(["-L", userlist])
    else:
        cmd.extend(["-l", "admin"])

    cmd.extend(["-P", passlist])
    if port:
        cmd.extend(["-s", str(port)])
    cmd.extend([target, service, "-t", "4", "-f"])

    if ctx:
        await ctx.info(f"Running Hydra against {target} ({service})")

    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=880)
    return {
        "stdout": stdout.decode(),
        "stderr": stderr.decode(),
        "returncode": proc.returncode,
        "tool": "hydra",
        "target": target,
        "service": service,
    }


@auth.tool(tags={"auth", "hash"})
async def hashcat_crack(
    hash_file: str,
    hash_type: int = 0,
    wordlist: str = "/usr/share/wordlists/rockyou.txt",
    rules: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Crack password hashes with hashcat.

    Args:
        hash_file: Path to file containing hashes.
        hash_type: Hashcat hash type number (0=MD5, 100=SHA1, etc.).
        wordlist: Path to wordlist for dictionary attack.
        rules: Optional path to rules file.
    """
    cmd = [
        "hashcat", "-m", str(hash_type), hash_file, wordlist,
        "--force", "--potfile-disable", "-o", "/tmp/hashcat_out.txt",
    ]
    if rules:
        cmd.extend(["-r", rules])

    if ctx:
        await ctx.info(f"Cracking hashes (type {hash_type}) from {hash_file}")

    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=1780)
    return {
        "stdout": stdout.decode(),
        "stderr": stderr.decode(),
        "returncode": proc.returncode,
        "tool": "hashcat",
    }
