# detectgen

Generates DQL (DNIF Query Language) detection use cases and queries from
free-text attack scenarios and optional log samples, grounded on
`DQL_CHEAT_SHEET.xlsx`.

## Install

    pip install -e ".[dev]"

## Usage

    export ANTHROPIC_API_KEY=<your-key>
    detectgen generate --scenario "Brute-force SSH login attempts against a jump host"

Optional flags:

    --scenario-file <path>       read the scenario from a file instead of --scenario
    --log-sample <path>          attach a sample log file (repeatable); field names
                                  found in it are used to ground the generated query
    --cheatsheet <path>          override the DQL cheat sheet location
                                  (default: DQL_CHEAT_SHEET.xlsx)
    --output-dir <path>          where reports are saved (default: usecases/)

Each run saves a markdown report under `usecases/` and appends an entry to
`usecases/index.json`.

## Tests

    pytest
