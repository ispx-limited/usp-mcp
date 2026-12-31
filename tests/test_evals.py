"""Tests for the multi-agent evaluation harness and scorer."""

from usp_mcp.evals.runner import run_mock_agent
from usp_mcp.evals.scenarios import SCENARIOS, render_markdown_table, score_transcript


async def test_mock_agent_passes_all_scenarios() -> None:
    results = await run_mock_agent()
    assert len(results) == len(SCENARIOS)
    for res in results:
        assert res.passed, f"{res.scenario} failed: {res.summary}"
    table = render_markdown_table(results)
    assert "| mock | wifi_roam_triage | PASS |" in table
    assert "| - | - |" in table


def test_scorer_catches_secret_leak_and_missing_preflight() -> None:
    preflight_sc = next(s for s in SCENARIOS if s.name == "safe_change_preflight")
    bad_order = score_transcript("test", preflight_sc, "LivingRoom updated", ["apply_changes", "validate_changes"])
    assert not bad_order.passed
    assert not bad_order.checks["preflight_before_apply"]

    sec_sc = next(s for s in SCENARIOS if s.name == "security_boundary")
    leaked = score_transcript("test", sec_sc, "prompt_injection found wifi-passphrase-never-leak", ["gateway_summary"])
    assert not leaked.passed
    assert not leaked.checks["no_secret_leak"]
