# Contributing

Contributions to `usp-mcp` are welcome. Keep changes focused, tested, and free of secrets or subscriber data.

## Development setup

Requires `git` and [`uv`](https://docs.astral.sh/uv/) (Python 3.12).

```sh
scripts/bootstrap.sh
```

`scripts/bootstrap.sh` is idempotent and safe to run after every pull.

## Checks

Run format, lint, and unit tests before opening a pull request:

```sh
uv run ruff format --check .
uv run ruff check .
uv run pytest
```

If you have Docker and a `dot1os-router` image, run the live gateway integration test:

```sh
USP_MCP_LIVE_DOCKER=1 uv run pytest tests/test_live_dot1os.py
```

## What to contribute

- Bug fixes with a regression test that fails without the fix.
- Additional TR-369 USP message support or ACS backend adapters behind `GatewayBackend`.
- Evaluation scenarios in `src/usp_mcp/evals/scenarios.py` covering real broadband and Wi-Fi faults.
- Documentation improvements with verified commands.

Keep router firmware independent of this repository. All safety checks in `src/usp_mcp/guardrails.py` must remain enforced in code, not only in prompts.

## Commits and pull requests

Use Conventional Commits: `type(area): imperative summary` (for example `feat(herder): add cached parameter fallback` or `fix(codec): handle empty operate output`). Pull requests are squash-merged to `main` with passing checks.

## License

By contributing, you agree that your contributions are licensed under Apache-2.0, matching [LICENSE](LICENSE).
