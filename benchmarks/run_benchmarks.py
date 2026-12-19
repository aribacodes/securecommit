import time
from securecommit.models import StagedContext, StagedFile, StagedLine
from securecommit.scanners.config_audit import scan_configs
from securecommit.scanners.secrets import scan_secrets


def _build_synthetic_context(num_files: int = 20, lines_per_file: int = 50) -> StagedContext:
    """Create an in-memory staged context to benchmark local scanner throughput."""
    ctx = StagedContext(repo_root=".")
    sample_lines = [
        'def process_request(user_id):',
        '    return f"SELECT * FROM users WHERE id = {user_id}"',
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',
        'api_key = "x9K2mP8qR4vW7zN1cB5tY0uL3"',
        'DEBUG=True',
        'USER root',
        'value = "normal_non_secret_string_for_testing"',
    ]

    for f_idx in range(num_files):
        path = f"src/module_{f_idx}.py" if f_idx % 2 == 0 else f"docker/service_{f_idx}.yml"
        is_config = f_idx % 2 != 0
        lines = [
            StagedLine(line_number=i + 1, content=sample_lines[i % len(sample_lines)])
            for i in range(lines_per_file)
        ]
        ctx.files[path] = StagedFile(path=path, added_lines=lines, is_config=is_config)

    return ctx


def benchmark(name: str, fn, ctx: StagedContext, runs: int = 10) -> tuple[float, int]:
    """Run a scanner multiple times and return (avg_ms, finding_count)."""
    findings_count = 0
    start = time.perf_counter()
    for _ in range(runs):
        findings_count = len(fn(ctx))
    elapsed_ms = ((time.perf_counter() - start) / runs) * 1000
    return elapsed_ms, findings_count


if __name__ == "__main__":
    ctx = _build_synthetic_context(num_files=20, lines_per_file=50)
    total_lines = sum(len(f.added_lines) for f in ctx.files.values())

    print(f"Benchmarking SecureCommit on {len(ctx.files)} staged files ({total_lines} added lines)...\n")
    print(f"{'Scanner':<22} | {'Avg Latency':<14} | {'Findings'}")
    print("-" * 52)

    for label, fn in [("Secrets (Entropy)", scan_secrets), ("Config Auditor", scan_configs)]:
        avg_ms, count = benchmark(label, fn, ctx)
        print(f"{label:<22} | {avg_ms:>8.2f} ms    | {count}")