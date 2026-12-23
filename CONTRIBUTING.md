# Contributing

Bug reports, fixes and documentation improvements are welcome. For a larger change, please open an issue first.

## Development setup

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/pytest
.venv/bin/ruff check .
```

The tests need no reMarkable account and no secrets.

## Pull requests

- Add a test for any change to `gateway.py`. For login or token changes, include the case that should be refused.
- Keep dependencies pinned.
- When updating remarkable-mcp, read any new tool before adding it to `READ_ONLY_TOOLS`.
- Never include real tokens, passwords or notes in code, tests, issues or screenshots.

Report security problems privately, as described in [SECURITY.md](SECURITY.md).
