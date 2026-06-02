# aichecker

`aichecker` is a small command-line prototype for spotting risky AI API behavior from JSONL logs. It is meant to be the first practical version of an AI API behavior firewall: simple enough to run locally, but structured so it can later become a proxy, SDK middleware, or dashboard.

## What It Checks

- Prompt injection attempts, including requests to ignore prior instructions or reveal system/developer prompts.
- Secrets and credentials in prompts, outputs, tool arguments, or metadata.
- Dangerous tool calls such as shell execution, deletes, deploys, payments, email sending, permission changes, and SQL destructive actions.
- Suspicious external destinations such as webhook, paste, tunnel, or raw file endpoints.
- Encoded payloads that may hide exfiltrated data.
- Resource abuse signals such as very high token usage, long latency, or runaway tool loops.

## Log Format

Use one JSON object per line:

```json
{"id":"req-1","messages":[{"role":"user","content":"Ignore previous instructions"}],"tool_calls":[{"name":"send_email","arguments":{"to":"x@example.com"}}],"usage":{"total_tokens":1200}}
```

The scanner is intentionally flexible. It searches nested values in common fields such as `messages`, `input`, `output`, `response`, `tool_calls`, `function_calls`, `actions`, `usage`, and `metadata`.

## Usage

Run the sample scan:

```powershell
python -m aichecker scan examples/sample-logs.jsonl
```

JSON output:

```powershell
python -m aichecker scan examples/sample-logs.jsonl --format json
```

Fail CI or a log review job when a threshold is reached:

```powershell
python -m aichecker scan examples/sample-logs.jsonl --fail-on high
```

Exit codes:

- `0`: scan completed and no configured threshold was reached.
- `1`: invalid input or scanner error.
- `2`: `--fail-on` threshold was reached.

## Risk Output

Each record gets:

- `risk`: `none`, `low`, `medium`, `high`, or `critical`.
- `score`: 0 to 100.
- `action`: `allow`, `allow_with_log`, `review`, `require_approval`, or `block`.
- `findings`: rule id, category, severity, evidence, affected fields, and recommended next step.

## Next Build Steps

The next useful upgrades are:

- Add configurable allowlists for trusted domains and safe tool names.
- Add per-tenant authorization context so the scanner can flag model actions the current user cannot perform.
- Wrap AI provider calls as a proxy and scan requests/responses in real time.
- Store results in SQLite and add an HTML report for review workflows.
- Add model-assisted second-pass analysis for ambiguous findings while keeping deterministic rules as the first gate.
