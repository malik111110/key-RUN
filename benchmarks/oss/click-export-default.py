"""Exercise a report export CLI with an explicit or implicit output format."""

import json
import sys

import click
from click.testing import CliRunner


ROW = {"shipment": "demo-42", "status": "ready"}
MISSING_FORMAT = "report format is missing"


@click.command()
@click.option("--csv", "output_format", flag_value="csv")
@click.option("--json", "output_format", flag_value="json", default=True)
def export(output_format):
    if output_format not in {"csv", "json"}:
        raise click.ClickException(MISSING_FORMAT)
    if output_format == "json":
        click.echo(json.dumps(ROW))
    else:
        click.echo(f"shipment,status\n{ROW['shipment']},{ROW['status']}")


def main():
    runner = CliRunner()
    csv = runner.invoke(export, ["--csv"], catch_exceptions=False)
    assert csv.exit_code == 0 and csv.stdout == "shipment,status\ndemo-42,ready\n", csv.output

    explicit_json = runner.invoke(export, ["--json"], catch_exceptions=False)
    assert explicit_json.exit_code == 0 and json.loads(explicit_json.stdout) == ROW

    default_export = runner.invoke(export, [], catch_exceptions=False)
    if default_export.exit_code == 1 and default_export.stderr == f"Error: {MISSING_FORMAT}\n":
        print("default-export-format-missing")
        sys.exit(10)
    assert default_export.exit_code == 0, default_export.output
    assert json.loads(default_export.stdout) == ROW
    print("PASS")


if __name__ == "__main__":
    main()
