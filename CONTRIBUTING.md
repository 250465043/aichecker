# Contributing

Thanks for your interest in improving `aichecker`.

This project is early and intentionally small. Contributions are most useful when they keep the scanner explainable, easy to run, and conservative about user data.

## Development Setup

Use Python 3.11 or newer.

```sh
git clone git@github.com:250465043/aichecker.git
cd aichecker
python -m pip install -e .
```

Run tests:

```sh
python -m pytest
```

Run a syntax check:

```sh
python -m compileall aichecker tests
```

Try the sample scan:

```sh
python -m aichecker scan examples/sample-logs.jsonl
```

## Good First Contributions

- Add sample logs for realistic AI API workflows.
- Improve detection rules with clear test cases.
- Add provider adapters for common log shapes.
- Add documentation for deployment patterns.
- Reduce false positives with allowlist or context-aware logic.

## Rule Contributions

When adding a new rule:

- Add a clear `rule_id`, category, severity, evidence, and recommendation.
- Prefer deterministic checks before model-assisted logic.
- Include at least one positive test and one safe or edge-case test.
- Avoid logging or printing raw secrets in test output.
- Keep findings explainable enough for a human reviewer to act on.

## Pull Requests

Before opening a pull request:

- Run `python -m pytest`.
- Run `python -m compileall aichecker tests`.
- Update README or examples when behavior changes.
- Keep the change focused on one problem.

## Project Direction

`aichecker` is meant to become an AI API behavior firewall. The core values are:

- Local-first scanning.
- Explainable findings.
- Low operational friction.
- Safe defaults for agentic and tool-using systems.
- Compatibility with CI, logs, proxies, and security workflows.
