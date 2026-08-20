import argparse
import os
import sys

from . import cheatsheet
from . import generator
from . import logsample
from . import report

DEFAULT_CHEATSHEET_PATH = "DQL_CHEAT_SHEET.xlsx"
DEFAULT_OUTPUT_DIR = "usecases"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="detectgen")
    subparsers = parser.add_subparsers(dest="command", required=True)

    generate = subparsers.add_parser("generate", help="Generate a detection use case from a scenario")
    generate.add_argument("--scenario", help="Scenario text")
    generate.add_argument("--scenario-file", help="Path to a file containing the scenario text")
    generate.add_argument("--log-sample", action="append", default=[], help="Path to a log sample file (repeatable)")
    generate.add_argument("--cheatsheet", default=DEFAULT_CHEATSHEET_PATH, help="Path to the DQL cheat sheet xlsx")
    generate.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR, help="Directory to save the generated report")

    return parser


def _read_scenario(args) -> str:
    if args.scenario:
        return args.scenario
    if args.scenario_file:
        try:
            with open(args.scenario_file) as f:
                return f.read()
        except OSError as exc:
            raise ValueError(
                f"could not read scenario file '{args.scenario_file}': {exc}"
            ) from exc
    raise ValueError("one of --scenario or --scenario-file is required.")


def _collect_log_hints(paths: list[str]) -> list[str]:
    hints = []
    for path in paths:
        try:
            with open(path) as f:
                text = f.read()
        except OSError as exc:
            print(f"Warning: could not read log sample '{path}': {exc}. Continuing without it.", file=sys.stderr)
            continue
        if not text.strip():
            print(f"Warning: log sample '{path}' is empty. Continuing without it.", file=sys.stderr)
            continue
        hints.append(logsample.extract_schema_hints(text))
    return hints


def main(argv: list[str] | None = None) -> int:
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("Error: ANTHROPIC_API_KEY is not set. Export it before running detectgen.", file=sys.stderr)
        return 1

    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        scenario = _read_scenario(args)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    log_hints = _collect_log_hints(args.log_sample)

    try:
        cheatsheet_text = cheatsheet.load_cheatsheet_text(args.cheatsheet)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(
            f"Error: could not load the DQL cheat sheet at '{args.cheatsheet}': {exc}. "
            f"Pass --cheatsheet <path> to specify a different location.",
            file=sys.stderr,
        )
        return 1

    try:
        use_case = generator.generate_use_case(scenario, cheatsheet_text, log_hints=log_hints)
    except generator.GenerationError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    path = report.save_report(use_case, output_dir=args.output_dir)
    print(f"Saved detection use case to {path}")
    if use_case.get("_validator_issues"):
        print(
            "Warning: syntax check flagged possible issues in the generated query. Review the report.",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
