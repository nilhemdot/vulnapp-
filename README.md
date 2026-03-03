# SecOrch — AI-Driven Security Orchestration Framework

An AI-powered security tool orchestration framework combining FastMCP v3 for tool orchestration, LiteLLM for unified multi-provider AI access, a custom multi-agent system with 6+ autonomous security agents, and a Textual terminal dashboard — all containerized with Docker Compose.

## Architecture

```
┌─────────────────────────────────────────────────┐
│              Textual TUI Dashboard              │
├─────────────────────────────────────────────────┤
│           Orchestrator (Supervisor)             │
│  ┌──────────┐ ┌──────────┐ ┌──────────────┐    │
│  │ BugBounty│ │CTFSolver │ │  CVE Intel   │    │
│  └──────────┘ └──────────┘ └──────────────┘    │
│  ┌──────────┐ ┌──────────┐ ┌──────────────┐    │
│  │ExploitGen│ │ Reporter │ │Cloud Auditor │    │
│  └──────────┘ └──────────┘ └──────────────┘    │
├─────────────────────────────────────────────────┤
│         LiteLLM (Claude / GPT-4 / Ollama)       │
├─────────────────────────────────────────────────┤
│  FastMCP Server (network_* web_* auth_* ...)    │
├─────────────────────────────────────────────────┤
│  nmap │ nuclei │ ffuf │ sqlmap │ hydra │ trivy  │
└─────────────────────────────────────────────────┘
```

## Quick Start

```bash
# Install locally
pip install -e ".[all]"

# Run the MCP server
python -m src.mcp.server

# Run the TUI dashboard
secorch

# Or use Docker Compose
docker compose up -d
```

## Configuration

All configuration lives in `config/`:

- `providers.yaml` — LLM provider settings (Claude, GPT-4, Ollama)
- `agents.yaml` — Agent definitions and tool assignments
- `tools.yaml` — Tool registry with categories and timeouts
- `chains.yaml` — Attack chain rules and phase templates

## Project Structure

```
secorch/
├── config/           # YAML configuration files
├── src/
│   ├── core/         # Decision engine, orchestrator, cache
│   ├── mcp/          # FastMCP server with namespaced tools
│   ├── agents/       # Autonomous security agents
│   ├── providers/    # Unified LLM interface (LiteLLM)
│   ├── parsers/      # Tool output parsers (nmap, nuclei)
│   ├── runners/      # Async subprocess management
│   ├── dashboard/    # Textual TUI application
│   └── models/       # Data models (findings, scans)
├── Dockerfile
├── docker-compose.yml
└── pyproject.toml
```

## Agents

| Agent | Role | Tools |
|-------|------|-------|
| BugBounty | Web app bug hunting | subfinder, nmap, nuclei, ffuf, sqlmap, nikto |
| CTFSolver | CTF challenge solving | nmap, ffuf, sqlmap, checksec, strings, objdump, hashcat |
| CVEIntel | CVE research & risk | nuclei, nmap |
| ExploitGen | PoC exploit development | checksec, strings, objdump, sqlmap, nmap |
| PentestReporter | Report generation | (uses findings data) |
| CloudAuditor | Cloud security audit | prowler, trivy, kube-bench |

## License

MIT
