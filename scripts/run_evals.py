#!/usr/bin/env python3
"""Run usp-mcp evaluation scenarios across mock, claude, gemini, codex, or qwen."""

from __future__ import annotations

import argparse
import asyncio
import os

from usp_mcp.evals.runner import run_agents
from usp_mcp.evals.scenarios import render_markdown_table


def main() -> None:
    parser = argparse.ArgumentParser(description="Run usp-mcp multi-agent evaluations.")
    parser.add_argument("--agents", default="mock", help="Comma-separated agent list (mock,claude,gemini,codex,qwen)")
    parser.add_argument("--backend", choices=("mock", "usp", "herder"), default="mock")
    parser.add_argument("--qwen-base-url", default=os.environ.get("QWEN_BASE_URL") or None)
    parser.add_argument("--qwen-model", default=os.environ.get("QWEN_MODEL", "qwen2.5-coder"))
    parser.add_argument("--qwen-api-key", default=os.environ.get("QWEN_API_KEY") or None)
    args = parser.parse_args()

    agents = [a.strip() for a in args.agents.split(",") if a.strip()]
    results = asyncio.run(
        run_agents(
            agents,
            backend=args.backend,
            qwen_base_url=args.qwen_base_url,
            qwen_model=args.qwen_model,
            qwen_api_key=args.qwen_api_key,
        )
    )
    print(render_markdown_table(results))
    if any(not r.passed for r in results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
