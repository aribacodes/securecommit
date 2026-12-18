import typer
from rich.console import Console
from securecommit.git_diff import get_staged_context
from securecommit.scanners.secrets import scan_secrets
from securecommit.scanners.sast_semgrep import scan_sast
from securecommit.scanners.sca_osv import scan_dependencies
from securecommit.scanners.config_audit import scan_configs

app = typer.Typer(help="SecureCommit — Shift-left Pre-Commit & CI/CD Security Assistant")
console = Console()


@app.callback()
def main():
    """SecureCommit CLI."""


@app.command()
def scan(path: str = typer.Option(".", help="Path to Git repository")):
    """Scan staged Git changes for secrets, SAST flaws, CVEs, and misconfigs."""
    ctx = get_staged_context(path)
    if not ctx.files:
        console.print("[green]✓ No staged changes to scan.[/green]")
        raise typer.Exit(code=0)

    console.print(f"[bold cyan]SecureCommit[/bold cyan] inspecting {len(ctx.files)} staged file(s)...")

    findings = []
    findings.extend(scan_secrets(ctx))
    findings.extend(scan_sast(ctx))
    findings.extend(scan_dependencies(ctx))
    findings.extend(scan_configs(ctx))

    if not findings:
        console.print("[green]✓ No security issues detected in staged changes.[/green]")
        raise typer.Exit(code=0)

    console.print(f"\n[bold red]✗ Blocked: Found {len(findings)} security issue(s):[/bold red]")
    for f in findings:
        console.print(
            f"  [{f.severity}] [bold]{f.rule_id}[/bold] ({f.category}) — {f.file_path}:{f.line_number}\n"
            f"    Snippet: [dim]{f.code_snippet}[/dim]\n"
            f"    Fix: {f.remediation}"
        )
    raise typer.Exit(code=1)


if __name__ == "__main__":
    app()