"""Textual TUI dashboard for the security orchestrator."""

from __future__ import annotations

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.message import Message
from textual.reactive import reactive
from textual.widgets import DataTable, Footer, Header, RichLog, Static
from textual import work, on
from rich.text import Text


class SecurityDashboard(App):
    """Interactive terminal dashboard for monitoring security scans."""

    CSS = """
    #main { height: 1fr; }
    #left { width: 1fr; min-width: 30; }
    #right { width: 2fr; }
    #findings-table { height: 2fr; }
    #agent-status { height: 1fr; border: solid green; }
    #scan-log { height: 1fr; }
    #targets { border: solid cyan; padding: 1; }
    .severity-critical { color: red; text-style: bold; }
    .severity-high { color: #ff6600; }
    .severity-medium { color: yellow; }
    .severity-low { color: cyan; }
    .severity-info { color: white; }
    """

    BINDINGS = [
        ("q", "quit", "Quit"),
        ("s", "start_scan", "Start Scan"),
        ("r", "refresh", "Refresh"),
        ("d", "toggle_dark", "Toggle Dark"),
    ]

    scan_target: reactive[str] = reactive("")
    scan_running: reactive[bool] = reactive(False)

    class FindingAdded(Message):
        def __init__(self, finding: dict) -> None:
            self.finding = finding
            super().__init__()

    class AgentStatusChanged(Message):
        def __init__(self, agent: str, status: str, task: str = "") -> None:
            self.agent = agent
            self.status = status
            self.task = task
            super().__init__()

    class ScanLogMessage(Message):
        def __init__(self, text: str) -> None:
            self.text = text
            super().__init__()

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="main"):
            with Vertical(id="left"):
                yield Static("Targets", id="targets")
                yield DataTable(id="agent-status", cursor_type="row")
            with Vertical(id="right"):
                yield DataTable(id="findings-table", cursor_type="row")
                yield RichLog(id="scan-log", highlight=True, markup=True)
        yield Footer()

    def on_mount(self) -> None:
        # Agent status table
        agents_table = self.query_one("#agent-status", DataTable)
        agents_table.add_columns("Agent", "Status", "Task")
        for agent in [
            "BugBounty", "CTFSolver", "CVEIntel",
            "ExploitGen", "PentestReporter", "CloudAuditor",
        ]:
            agents_table.add_row(agent, "idle", "-")

        # Findings table
        findings = self.query_one("#findings-table", DataTable)
        findings.add_columns("Severity", "Title", "Target", "Tool", "CVEs")

        # Initial log
        log = self.query_one("#scan-log", RichLog)
        log.write("[bold green]Security Orchestrator ready.[/]")
        log.write("[dim]Press 's' to start a scan, 'q' to quit.[/]")

    @on(FindingAdded)
    def handle_finding(self, message: FindingAdded) -> None:
        f = message.finding
        table = self.query_one("#findings-table", DataTable)
        severity_styles = {
            "critical": "red bold",
            "high": "#ff6600",
            "medium": "yellow",
            "low": "cyan",
            "info": "white",
        }
        severity = f.get("severity", "info")
        style = severity_styles.get(severity, "white")
        table.add_row(
            Text(severity.upper(), style=style),
            (f.get("title", "")[:50]),
            f.get("target", ""),
            f.get("source_tool", ""),
            ", ".join(f.get("cve_ids", [])[:3]) or "-",
        )
        log = self.query_one("#scan-log", RichLog)
        log.write(f"[{style}]> {severity.upper()}[/] {f.get('title', '')} -> {f.get('target', '')}")

    @on(AgentStatusChanged)
    def handle_agent_status(self, message: AgentStatusChanged) -> None:
        table = self.query_one("#agent-status", DataTable)
        status_icons = {
            "idle": "idle",
            "working": "working",
            "error": "error",
            "done": "done",
        }
        for row in table.rows:
            cells = table.get_row(row.key)
            if cells[0] == message.agent:
                table.update_cell(
                    row.key, "Status", status_icons.get(message.status, message.status)
                )
                if message.task:
                    table.update_cell(row.key, "Task", message.task[:40])
                break

    @on(ScanLogMessage)
    def handle_log(self, message: ScanLogMessage) -> None:
        log = self.query_one("#scan-log", RichLog)
        log.write(message.text)

    def action_start_scan(self) -> None:
        if self.scan_running:
            return
        log = self.query_one("#scan-log", RichLog)
        log.write("[bold yellow]Starting security assessment...[/]")
        self.scan_running = True
        self.run_scan()

    @work(thread=True)
    def run_scan(self) -> None:
        """Background worker for scan execution."""
        self.post_message(self.AgentStatusChanged("BugBounty", "working", "Initializing"))
        self.post_message(self.ScanLogMessage("[dim]Scan worker started.[/]"))
        # Actual scan logic is wired in when orchestrator is attached
        self.post_message(self.AgentStatusChanged("BugBounty", "idle"))
        self.scan_running = False

    def action_toggle_dark(self) -> None:
        self.theme = "textual-dark" if self.theme == "textual-light" else "textual-light"


def main() -> None:
    """Entry point for the dashboard."""
    SecurityDashboard().run()


if __name__ == "__main__":
    main()
