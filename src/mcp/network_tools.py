"""Network reconnaissance MCP tools (nmap, subfinder, nuclei)."""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import tempfile

from fastmcp import FastMCP, Context

network = FastMCP("NetworkTools")


@network.tool(tags={"recon", "network"})
async def nmap_scan(
    target: str,
    ports: str = "1-1000",
    scan_type: str = "sV",
    ctx: Context | None = None,
) -> dict:
    """Run nmap port scan with service detection.

    Args:
        target: IP address, hostname, or CIDR range to scan.
        ports: Port range to scan (e.g. '1-1000', '80,443,8080').
        scan_type: Nmap scan type flag without dash (e.g. 'sV', 'sS', 'sT').
    """
    cmd = f"nmap -{scan_type} -T4 --open -p {shlex.quote(ports)} -oX - {shlex.quote(target)}"
    if ctx:
        await ctx.info(f"Running: {cmd}")
    proc = await asyncio.create_subprocess_shell(
        cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=580)
    return {
        "stdout": stdout.decode(),
        "stderr": stderr.decode(),
        "returncode": proc.returncode,
        "tool": "nmap",
        "target": target,
    }


@network.tool(tags={"recon", "subdomain"})
async def subfinder_enum(
    domain: str,
    ctx: Context | None = None,
) -> dict:
    """Enumerate subdomains using subfinder.

    Args:
        domain: Root domain to enumerate subdomains for.
    """
    proc = await asyncio.create_subprocess_exec(
        "subfinder", "-d", domain, "-silent",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=280)
    subs = [s.strip() for s in stdout.decode().splitlines() if s.strip()]
    return {"domain": domain, "subdomains": subs, "count": len(subs)}


@network.tool(tags={"vuln", "scanning"})
async def nuclei_scan(
    targets: list[str],
    severity: str = "medium,high,critical",
    templates: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Run Nuclei vulnerability scanner against targets.

    Args:
        targets: List of URLs or hosts to scan.
        severity: Comma-separated severity levels to include.
        templates: Optional path to specific nuclei templates.
    """
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write("\n".join(targets))
        targets_file = f.name
    output_file = tempfile.mktemp(suffix=".jsonl")

    cmd = [
        "nuclei", "-l", targets_file, "-severity", severity,
        "-jsonl", "-o", output_file, "-silent", "-nc",
    ]
    if templates:
        cmd.extend(["-t", templates])

    if ctx:
        await ctx.info(f"Scanning {len(targets)} targets at severity={severity}")

    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        await asyncio.wait_for(proc.communicate(), timeout=1780)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.communicate()

    findings = []
    if os.path.exists(output_file):
        with open(output_file) as fh:
            for line in fh:
                if line.strip():
                    findings.append(json.loads(line))
        os.unlink(output_file)
    os.unlink(targets_file)

    return {"findings": findings, "count": len(findings), "tool": "nuclei"}


@network.tool(tags={"recon", "dns"})
async def dig_lookup(
    domain: str,
    record_type: str = "A",
    ctx: Context | None = None,
) -> dict:
    """Perform DNS lookup using dig.

    Args:
        domain: Domain name to look up.
        record_type: DNS record type (A, AAAA, MX, TXT, NS, CNAME, etc.).
    """
    proc = await asyncio.create_subprocess_exec(
        "dig", "+short", domain, record_type,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)
    records = [r.strip() for r in stdout.decode().splitlines() if r.strip()]
    return {"domain": domain, "type": record_type, "records": records}
