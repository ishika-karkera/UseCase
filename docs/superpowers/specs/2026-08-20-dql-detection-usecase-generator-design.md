# DQL Detection Use Case Generator — Design Spec

Date: 2026-08-20
Status: Approved

## Purpose

Given a free-text attack scenario (and, optionally, one or more sample log
lines), generate a complete detection use case — title, description, MITRE
ATT&CK mapping where applicable, required log fields, detection logic
explanation, false-positive notes, suggested severity — together with a DQL
(DNIF Query Language) query implementing the detection. The generated query
must be grounded in `DQL_CHEAT_SHEET.xlsx`, the authoritative reference for
DQL syntax, pipeline stages, functions, and legacy directives, so output
stays syntactically compatible with real DQL.

## Why an LLM-driven approach

DQL detections are highly scenario-specific (field names, thresholds, join
logic vary per attack and per log source), and log sample formats are
unpredictable (JSON, KV, raw/syslog-ish text). A fixed template library would
need constant expansion and would fail on novel scenarios or unfamiliar log
shapes. An LLM grounded on the cheat sheet content, plus lightweight
structural hints extracted from any log sample provided, can reason about
both the attack pattern and the actual field names present in real logs,
producing a tailored query rather than a generic one. A rule-based
alternative was considered and rejected for this reason; a rule-based
structural linter is still used as a safety net (see Validation below), just
not as the primary generation mechanism.

## Interface

A Python CLI package, `detectgen`, installable via `pip install -e .`,
exposing:

```
detectgen generate --scenario "<text>" [--scenario-file <path>]
                    [--log-sample <path>]...
                    [--cheatsheet <path>]
                    [--output-dir usecases/]
```

- `--scenario` / `--scenario-file`: the attack/scenario description (one of
  the two required).
- `--log-sample`: repeatable; each is a file containing sample log lines.
  Optional.
- `--cheatsheet`: override path to the DQL cheat sheet xlsx. Defaults to
  `DQL_CHEAT_SHEET.xlsx` in the project root.
- `--output-dir`: where generated reports and the index are written.
  Defaults to `usecases/`.

Requires `ANTHROPIC_API_KEY` in the environment.

## Components

One module per responsibility, each independently testable:

### `cheatsheet.py`
Parses all 10 sheets of `DQL_CHEAT_SHEET.xlsx` (Start Here, Basic Syntax,
Pipeline Stages, Functions Reference, Legacy Directives, Real Pipeline
Examples, Regex & Schema on Read, More Query Patterns, SQL to DQL Map, Usage
at a Glance) into a single condensed text reference suitable for inclusion
in an LLM prompt. Caches the result to disk (`data/cheatsheet_cache.json`)
keyed on the source file's mtime, so the xlsx is only re-parsed when it
changes.

### `logsample.py`
Accepts raw text from one or more log sample files and produces a short
"schema hints" summary, best-effort:
- If the sample parses as JSON (single object, array, or JSON-lines),
  extract field paths (including nested, dotted paths).
- Else if the sample matches repeated `key=value` patterns, regex-extract
  the distinct keys.
- Else pass through a truncated raw excerpt unchanged.

This is a hint extractor, not a full log parser — deeper interpretation
(e.g. inferring a likely `stream` name or field semantics) is left to the
LLM, which receives both the hints and the raw excerpt.

### `prompt.py`
Assembles the system and user prompt sent to the LLM:
- System prompt: role/instructions, the full cheat sheet reference text,
  and a strict output JSON schema the model must follow (see Output Schema
  below).
- User prompt: the scenario text, plus the log-sample schema hints and raw
  excerpt(s) if provided.

### `generator.py`
Calls the Anthropic API with the assembled prompt and parses the response
as JSON against the expected schema. If parsing/schema validation fails,
retries once with a follow-up message describing what was wrong with the
prior response. Handles transient network/API errors (429/503) with one
bounded retry; other errors surface immediately.

### `validator.py`
A lightweight, rule-based structural linter over the generated DQL query
(not a full grammar parser). Checks:
- Query starts with `stream=<name>`, `stream=*`, or `stream in (...)`.
- Every stage introduced after a `|` is a recognized modern pipe stage
  (`select`, `groupby`, `having`, `duration`, `limit`, `last`, `first`,
  `timeslice`) or, for legacy-style queries chained with `>>`, a recognized
  `_directive` (`_fetch`, `_agg`, `_checkif`, `_store`, `_retrieve`, `_sort`,
  `_trigger`, `_export`, `_limit`, `_field`, `_lookup`).
- Quotes and parentheses are balanced.
- `having` never appears without a preceding `groupby`.

If issues are found, the query and the specific complaints are sent back to
the LLM once for a repair attempt. If issues remain after that, the report
is still generated but flagged (see Error Handling).

### `report.py`
Renders the final structured result into a markdown report and writes it to
`<output-dir>/<date>-<slug>.md`. Appends an entry (title, MITRE techniques,
tags, date, file path) to `<output-dir>/index.json` so the growing set of
generated use cases stays browsable/searchable.

### `cli.py`
Argument parsing and orchestration: reads inputs, calls the modules above in
sequence, prints the final report path (and, on request, the full content)
to the terminal.

## Output Schema

The LLM must return JSON with this shape:

```json
{
  "title": "string",
  "description": "string",
  "mitre_techniques": ["T1110", "..."],
  "log_sources": ["string, e.g. stream name / product"],
  "required_fields": ["string"],
  "detection_logic": "string — plain-English explanation of the approach",
  "dql_query": "string — the DQL query",
  "false_positives": "string",
  "severity": "low | medium | high | critical",
  "tuning_notes": "string"
}
```

`mitre_techniques` is an empty array when no clean ATT&CK mapping applies —
the model is not forced to invent one.

## Data Flow

1. User runs `detectgen generate` with a scenario and optional log samples.
2. `logsample.py` extracts schema hints from any log samples (warns and
   continues if a sample file is unreadable or empty — log samples are an
   enhancement, not a hard requirement).
3. `cheatsheet.py` loads the cached (or freshly parsed) cheat sheet
   reference text.
4. `prompt.py` assembles the full prompt.
5. `generator.py` calls the LLM and returns the parsed structured result.
6. `validator.py` checks `dql_query`; on issues, one repair round-trip through
   `generator.py` is attempted.
7. `report.py` renders and saves the markdown report and updates the index.
8. `cli.py` prints the saved path (and content, if requested).

## Error Handling

- Missing `ANTHROPIC_API_KEY`: fail fast with a clear message, before any
  parsing work.
- Cheat sheet xlsx missing/unreadable: clear error naming the expected path
  and the `--cheatsheet` override flag.
- LLM response not valid JSON / doesn't match schema: one retry with a
  corrective follow-up; on a second failure, exit with an error showing the
  raw model output for debugging.
- Validator still flags issues after the one repair round-trip: do not block
  output (the linter is heuristic and can have false positives) — the
  report includes a visible "⚠ syntax check flagged possible issues — review
  before deploying" banner plus the specific complaints.
- Anthropic API network errors (timeout, rate limit, 5xx): one bounded retry
  on transient failures; other errors surface directly, no silent infinite
  retries.
- Log sample file unreadable or empty: warn and continue without it.

## Testing

- `cheatsheet.py`: parsing the real xlsx produces non-empty text covering
  all 10 sheet names.
- `logsample.py`: fixture-based tests for a JSON-lines sample, a KV-style
  sample, and an unstructured raw-text sample, verifying correct hint
  extraction for each shape.
- `validator.py`: table-driven tests using the cheat sheet's own "Real
  Pipeline Examples" queries as known-good positive cases, plus deliberately
  broken queries (unbalanced quotes, `having` with no `groupby`, unknown
  stage name) as negative cases.
- `generator.py` / `prompt.py`: integration test with the Anthropic client
  mocked, verifying prompt assembly includes the scenario, log hints, and
  cheat sheet reference, and that a well-formed mock response flows
  correctly through to `report.py`.
- `report.py`: unit test that rendering a sample structured result produces
  the expected markdown sections and correctly appends to
  `usecases/index.json`.
- No test makes a real Anthropic API call by default. An optional manual
  smoke-test script, run explicitly outside `pytest`, is provided separately
  for end-to-end verification against the live API.

## Out of Scope (for this iteration)

- Web UI or API service — CLI only.
- Multi-provider LLM support — Anthropic API only.
- Full DQL grammar parser/formal validator — the structural linter is
  heuristic by design.
- Automatic deployment of generated queries into DNIF.
