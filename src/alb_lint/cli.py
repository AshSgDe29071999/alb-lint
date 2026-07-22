"""CLI entry point for alb-lint."""

from __future__ import annotations

import json
from typing import Optional

import typer

from alb_lint.checks import format_text, lint


def main(
    load_balancer_arn: Optional[str] = typer.Option(
        None, "--load-balancer-arn", help="ARN of a specific Application Load Balancer"
    ),
    all_albs: bool = typer.Option(
        False, "--all", help="Lint all Application Load Balancers in the region"
    ),
    profile: Optional[str] = typer.Option(
        None, "--profile", help="AWS shared credentials profile"
    ),
    region: Optional[str] = typer.Option(None, "--region", help="AWS region"),
    as_json: bool = typer.Option(False, "--json", help="Emit machine-readable JSON"),
) -> None:
    """Lint AWS Application Load Balancers for common misconfigurations."""
    if not load_balancer_arn and not all_albs:
        typer.echo("Error: provide --load-balancer-arn or --all", err=True)
        raise typer.Exit(code=1)

    report = lint(
        load_balancer_arn=load_balancer_arn,
        all_albs=all_albs,
        profile=profile,
        region=region,
    )
    if as_json:
        typer.echo(json.dumps(report.to_dict(), indent=2, default=str))
    else:
        typer.echo(format_text(report))
    raise typer.Exit(code=1 if report.has_fail else 0)


def app() -> None:
    typer.run(main)


if __name__ == "__main__":
    app()
