"""Cloud security auditing MCP tools."""

from __future__ import annotations

import asyncio

from fastmcp import FastMCP, Context

cloud = FastMCP("CloudTools")


@cloud.tool(tags={"cloud", "aws"})
async def prowler_scan(
    service: str | None = None,
    severity: str = "high,critical",
    ctx: Context | None = None,
) -> dict:
    """Run Prowler AWS security audit.

    Args:
        service: Specific AWS service to audit (e.g. 's3', 'iam', 'ec2').
        severity: Minimum severity level to report.
    """
    cmd = ["prowler", "aws", "--severity", severity, "-M", "json", "-F", "/dev/stdout"]
    if service:
        cmd.extend(["--service", service])

    if ctx:
        await ctx.info(f"Running Prowler audit (service={service or 'all'})")

    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=1780)
    return {
        "stdout": stdout.decode(),
        "stderr": stderr.decode(),
        "returncode": proc.returncode,
        "tool": "prowler",
    }


@cloud.tool(tags={"cloud", "containers"})
async def trivy_scan(
    target: str,
    scan_type: str = "image",
    severity: str = "HIGH,CRITICAL",
    ctx: Context | None = None,
) -> dict:
    """Scan container images or filesystems for vulnerabilities with Trivy.

    Args:
        target: Image name, filesystem path, or repository URL.
        scan_type: Type of scan ('image', 'fs', 'repo', 'config').
        severity: Comma-separated severity levels to include.
    """
    cmd = [
        "trivy", scan_type, target,
        "--severity", severity,
        "--format", "json",
        "--quiet",
    ]

    if ctx:
        await ctx.info(f"Trivy scanning {scan_type}: {target}")

    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=580)
    return {
        "stdout": stdout.decode(),
        "stderr": stderr.decode(),
        "returncode": proc.returncode,
        "tool": "trivy",
        "target": target,
        "scan_type": scan_type,
    }


@cloud.tool(tags={"cloud", "kubernetes"})
async def kube_bench_audit(
    benchmark: str = "cis-1.8",
    ctx: Context | None = None,
) -> dict:
    """Run kube-bench CIS Kubernetes security benchmark.

    Args:
        benchmark: Benchmark version to use (e.g. 'cis-1.8').
    """
    cmd = ["kube-bench", "run", "--benchmark", benchmark, "--json"]

    if ctx:
        await ctx.info(f"Running kube-bench ({benchmark})")

    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=300)
    return {
        "stdout": stdout.decode(),
        "stderr": stderr.decode(),
        "returncode": proc.returncode,
        "tool": "kube-bench",
        "benchmark": benchmark,
    }
