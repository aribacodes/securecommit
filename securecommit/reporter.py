from typing import List
from rich.console import Console
from rich.table import Table
from securecommit.models import Finding

console = Console()

SEVERITY_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
}


def print_terminal_report(blocking: List[Finding], warnings: List[Finding]) -> None:
    """Render unified security findings as a color-coded Rich table."""
    all_findings = blocking + warnings
    if not all_findings:
        console.print("[bold green]✓ SecureCommit passed — no security issues detected.[/bold green]")
        return

    table = Table(
        title="SecureCommit Pre-Commit Security Report",
        show_lines=True,
        header_style="bold white on blue",
    )
    table.add_column("Severity", width=10)
    table.add_column("Category", width=8)
    table.add_column("Rule ID", width=22)
    table.add_column("Location", width=24)
    table.add_column("Message & Remediation")

    for f in all_findings:
        sev_style = SEVERITY_COLORS.get(f.severity, "white")
        status_tag = "BLOCK" if f in blocking else "WARN"
        table.add_row(
            f"[{sev_style}]{f.severity}[/{sev_style}]\n[dim]({status_tag})[/dim]",
            f.category,
            f.rule_id,
            f"{f.file_path}:{f.line_number}",
            f"{f.message}\n[dim]Snippet: {f.code_snippet}[/dim]\n[green]Fix:[/green] {f.remediation}",
        )

    console.print(table)
    if blocking:
        console.print(
            f"\n[bold red]✗ Commit blocked:[/bold red] {len(blocking)} blocking issue(s), "
            f"{len(warnings)} warning(s)."
        )
    else:
        console.print(
            f"\n[bold yellow]⚠ Commit allowed with {len(warnings)} warning(s).[/bold yellow]"
        )