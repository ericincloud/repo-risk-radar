# Contributing

Thanks for helping improve `repo-risk-radar`.

## Local Setup

```bash
python -m pip install -e ".[dev]"
```

Run tests:

```bash
python -m pytest
```

If `pytest` is not installed, the current tests also run with:

```bash
python -m unittest discover -s tests
```

## Rule Contributions

Good rules should be:

- High signal for maintainers.
- Explainable in one short paragraph.
- Paired with a concrete suggested fix.
- Covered by a focused test fixture.

Avoid rules that only produce noisy style feedback or require deep project-specific context.

## Pull Requests

Please include:

- A short explanation of the risk being detected.
- Tests for new or changed behavior.
- Any tradeoffs or likely false positives.
