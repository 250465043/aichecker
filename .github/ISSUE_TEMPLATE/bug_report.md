---
name: Bug report
about: Report a scanner bug or incorrect behavior
title: "[Bug]: "
labels: bug
assignees: ""
---

## What happened?

Describe the bug clearly.

## Expected behavior

What should have happened instead?

## Reproduction

```sh
python -m aichecker scan path/to/logs.jsonl
```

Minimal JSONL example:

```json
{"id":"example","messages":[{"role":"user","content":"..."}]}
```

## Environment

- OS:
- Python version:
- aichecker commit/version:

## Notes

Do not include production secrets, private prompts, customer data, or unredacted logs.
