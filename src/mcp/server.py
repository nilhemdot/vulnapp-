"""Main FastMCP orchestrator server with mounted tool namespaces."""

from __future__ import annotations

from fastmcp import FastMCP

from .network_tools import network
from .web_tools import web
from .auth_tools import auth
from .binary_tools import binary
from .cloud_tools import cloud

main = FastMCP(
    name="SecurityOrchestrator",
    instructions=(
        "Security tool orchestration server. Tools are namespaced by category: "
        "network_*, web_*, auth_*, binary_*, cloud_*. Start with reconnaissance, "
        "then scan discovered services, then test for vulnerabilities."
    ),
)

# Mount sub-servers with namespaces
# Tools become network_nmap_scan, web_ffuf_fuzz, auth_hydra_attack, etc.
main.mount(network, namespace="network")
main.mount(web, namespace="web")
main.mount(auth, namespace="auth")
main.mount(binary, namespace="binary")
main.mount(cloud, namespace="cloud")


@main.resource("config://orchestrator/status")
def orchestrator_status() -> dict:
    """Return orchestrator runtime status."""
    return {
        "status": "running",
        "registered_namespaces": ["network", "web", "auth", "binary", "cloud"],
    }


@main.prompt()
def full_assessment(target: str, scope: str = "full") -> str:
    """Generate a prompt for a full security assessment workflow."""
    return f"""Perform a {scope} security assessment of {target}:
1. Run network_subfinder_enum for subdomain discovery
2. Run network_nmap_scan on discovered hosts
3. For HTTP services, run web_ffuf_fuzz and network_nuclei_scan
4. Test promising endpoints with web_sqlmap_test
5. For login services, run auth_hydra_attack with default credentials
6. Compile findings into a prioritized vulnerability report"""


@main.prompt()
def ctf_challenge(challenge_type: str, description: str) -> str:
    """Generate a prompt for solving a CTF challenge."""
    return f"""Solve the following {challenge_type} CTF challenge:

{description}

Approach:
1. Analyze the challenge description and any provided files
2. Identify the challenge category and likely techniques
3. Use appropriate tools based on the category
4. Document your methodology and solution"""


def run() -> None:
    """Entry point for the MCP server."""
    main.run(transport="streamable-http", host="0.0.0.0", port=8000)


if __name__ == "__main__":
    run()
