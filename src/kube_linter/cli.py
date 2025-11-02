from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List

import typer
from rich.console import Console
from rich.table import Table

from .checks import run_all_checks
from .loader import load_yaml_documents

app = typer.Typer(help="Kubernetes/Helm manifest policy linter")
console = Console()


@app.command("scan")
def scan(
    path: str = typer.Argument(".", help="File or directory to scan for YAML manifests"),
    github_annotations: bool = typer.Option(
        False, "--github-annotations", help="Emit GitHub Actions annotations"
    ),
    output: str = typer.Option("table", "--output", case_sensitive=False, help="table|json"),
) -> None:
    """Scan Kubernetes manifests for policy violations."""
    files = _collect_yaml_files(Path(path))
    findings: List[Dict[str, Any]] = []
    for f in files:
        for idx, doc in enumerate(load_yaml_documents(f)):
            if not isinstance(doc, dict):
                continue
            these = run_all_checks(doc, file=str(f), doc_index=idx)
            findings.extend(these)

    if github_annotations:
        _emit_github_annotations(findings)

    if output.lower() == "json":
        console.print_json(json.dumps(findings, indent=2, default=str))
    else:
        _print_table(findings)

    if any(f["level"] == "error" for f in findings):
        raise typer.Exit(code=2)


def _collect_yaml_files(root: Path) -> List[Path]:
    if root.is_file() and root.suffix in (".yml", ".yaml"):
        return [root]
    files: List[Path] = []
    for p in root.rglob("*"):
        if p.suffix in (".yml", ".yaml") and p.is_file():
            files.append(p)
    return files


def _print_table(findings: Iterable[Dict[str, Any]]) -> None:
    table = Table(title="Policy Findings")
    table.add_column("Level")
    table.add_column("File")
    table.add_column("Kind/Name")
    table.add_column("Rule")
    table.add_column("Message")
    for f in findings:
        table.add_row(
            f["level"].upper(),
            f["file"],
            f"{f.get('kind','?')}/{f.get('name','?')}",
            f["rule"],
            f["message"],
        )
    console.print(table)


def _emit_github_annotations(findings: Iterable[Dict[str, Any]]) -> None:
    for f in findings:
        level = "error" if f["level"] == "error" else "warning"
        print(f"::{level} file={f['file']}::[{f['rule']}] {f['kind']}/{f['name']}: {f['message']}")


def main() -> None:
    # Subcommand only. Use: kube-lint-df scan <path> (or python -m kube_linter.cli scan <path>)
    app()


if __name__ == "__main__":
    main()