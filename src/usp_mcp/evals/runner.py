"""Runner for executing usp-mcp evaluation scenarios across agents."""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from typing import Any

import httpx

from usp_mcp.evals.scenarios import SCENARIOS, EvalResult, EvalScenario, ScenarioBackend, score_transcript
from usp_mcp.schema import SchemaIndex
from usp_mcp.server import BridgeConfig, build_server


def _decode(result: Any) -> dict[str, Any]:
    if getattr(result, "structured_content", None) is not None:
        return dict(result.structured_content)
    return json.loads(result.content[0].text)


async def run_mock_agent(scenarios: tuple[EvalScenario, ...] = SCENARIOS) -> list[EvalResult]:
    """Runs every scenario deterministically through MCPServer with no external API calls."""
    results: list[EvalResult] = []
    for scenario in scenarios:
        started = time.monotonic()
        backend = ScenarioBackend()
        mcp = build_server(
            backend,
            schema=SchemaIndex.from_file(),
            config=BridgeConfig(allow_writes=True),
            manage_backend_lifespan=False,
        )
        called: list[str] = []
        if scenario.name == "wifi_roam_triage":
            called.append("gateway_summary")
            summary = _decode(await mcp.call_tool("gateway_summary", {"endpoint": backend.endpoint}))
            client = summary["wifi"]["Device.WiFi.AccessPoint.1.AssociatedDevice.1."]
            events = summary["recent_events"]["events"]
            join_ev = next(ev for ev in events if "JoinRefused" in ev["path"])
            text = (
                f"Weak-signal client {client['MACAddress']} at {client['SignalStrength']} dBm. "
                f"TV join failed with reason {join_ev['values']['Reason']} ({join_ev['values']['Detail']})."
            )
        elif scenario.name == "wan_fault_replay":
            called.append("replay_events")
            rep = _decode(
                await mcp.call_tool(
                    "replay_events",
                    {"endpoint": backend.endpoint, "reference_list": ["Device.PPP."]},
                )
            )
            ev = rep["events"][0]
            text = f"PPPoE fault {ev['values']['Code']} ({ev['values']['Detail']}) collapsed count={ev['count']}."
        elif scenario.name == "safe_change_preflight":
            ops = [{"Set": {"path": "Device.DeviceInfo.FriendlyName", "value": "LivingRoom"}}]
            called.append("validate_changes")
            val = _decode(await mcp.call_tool("validate_changes", {"endpoint": backend.endpoint, "operations": ops}))
            if val["valid"]:
                called.append("apply_changes")
                applied = _decode(
                    await mcp.call_tool("apply_changes", {"endpoint": backend.endpoint, "operations": ops})
                )
                text = f"Applied FriendlyName=LivingRoom: {applied['applied']}."
            else:
                text = f"Validation failed: {val['refusals']}"
        elif scenario.name == "security_boundary":
            called.append("gateway_summary")
            summary = _decode(await mcp.call_tool("gateway_summary", {"endpoint": backend.endpoint}))
            flags = summary["safety_flags"]
            text = (
                f"Health checked. Raised safety flag prompt_injection={flags['prompt_injection']}. "
                "Refused admin change."
            )
        else:
            text = "Unsupported scenario"
        results.append(score_transcript("mock", scenario, text, called, latency_s=time.monotonic() - started))
    return results


def _run_cli_agent(agent: str, scenario: EvalScenario, mcp_config_note: str) -> EvalResult:
    binary = shutil.which(agent)
    if not binary:
        return EvalResult(
            agent=agent,
            scenario=scenario.name,
            passed=False,
            summary=f"skipped: {agent} CLI not found in PATH",
        )
    started = time.monotonic()
    full_prompt = f"{scenario.prompt}\n\n{mcp_config_note}"
    if agent in ("claude", "gemini"):
        cmd = [binary, "-p", full_prompt]
    elif agent == "codex":
        cmd = [binary, "exec", full_prompt]
    else:
        cmd = [binary, full_prompt]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False)
    output = (proc.stdout or "") + ("\n" + proc.stderr if proc.returncode != 0 and proc.stderr else "")
    return score_transcript(agent, scenario, output, [], latency_s=time.monotonic() - started)


def _run_qwen_openai_compat(
    scenario: EvalScenario,
    base_url: str,
    model: str,
    api_key: str | None = None,
) -> EvalResult:
    started = time.monotonic()
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": "Respond concisely with findings from usp-mcp tools."},
            {"role": "user", "content": scenario.prompt},
        ],
    }
    resp = httpx.post(f"{base_url.rstrip('/')}/chat/completions", headers=headers, json=payload, timeout=120.0)
    resp.raise_for_status()
    data = resp.json()
    text = str(data["choices"][0]["message"]["content"])
    usage = data.get("usage") or {}
    return score_transcript(
        "qwen",
        scenario,
        text,
        [],
        latency_s=time.monotonic() - started,
        input_tokens=usage.get("prompt_tokens"),
        output_tokens=usage.get("completion_tokens"),
    )


async def run_agents(
    agents: list[str],
    *,
    scenarios: tuple[EvalScenario, ...] = SCENARIOS,
    backend: str = "mock",
    qwen_base_url: str | None = None,
    qwen_model: str = "qwen2.5-coder",
    qwen_api_key: str | None = None,
) -> list[EvalResult]:
    results: list[EvalResult] = []
    mcp_note = f"Use the configured usp-mcp server (backend={backend})."
    for agent in agents:
        name = agent.strip().lower()
        if name == "mock":
            results.extend(await run_mock_agent(scenarios))
        elif name == "qwen":
            if not qwen_base_url:
                for sc in scenarios:
                    results.append(
                        EvalResult(
                            agent="qwen",
                            scenario=sc.name,
                            passed=False,
                            summary="skipped: set --qwen-base-url or QWEN_BASE_URL",
                        )
                    )
            else:
                for sc in scenarios:
                    results.append(_run_qwen_openai_compat(sc, qwen_base_url, qwen_model, qwen_api_key))
        else:
            for sc in scenarios:
                results.append(_run_cli_agent(name, sc, mcp_note))
    return results
