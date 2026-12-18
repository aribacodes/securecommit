import typer
from rich.console import Console
from securecommit.git_diff import get_staged_context

app = typer.Typer(help="SecureCommit — Shift-left Pre-Commit & CI/CD Security Assistant")
console = Console()


@app.command()
def scan(path: str = typer.Option(".", help="Path to Git repository")):
    """Scan staged Git changes for secrets, SAST flaws, CVEs, and misconfigs."""
    ctx = get_staged_context(path)
    if not ctx.files:
        console.print("[green]✓ No staged changes to scan.[/green]")
        raise typer.Exit(code=0)

    console.print(f"[bold cyan]SecureCommit[/bold cyan] inspecting {len(ctx.files)} staged file(s):")
    for rel_path, sfile in ctx.files.items():
        tags = []
        if sfile.is_manifest:
            tags.append("MANIFEST")
        if sfile.is_config:
            tags.append("CONFIG")
        tag_str = f" [{'/'.join(tags)}]" if tags else ""
        console.print(f"  • [bold]{rel_path}[/bold]{tag_str} ({len(sfile.added_lines)} added lines)")


if __name__ == "__main__":
    app()