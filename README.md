# usp-mcp

External TR-369 (USP) to Model Context Protocol (MCP) bridge for broadband gateways.

`usp-mcp` lets AI support tools, NOC agents, and engineers inspect TR-181 gateways, replay buffered events, run diagnostics, dry-run configuration changes, and generate sanitized containerlab digital twins without putting a language model or shell access on the router.

## Backends

One MCP tool surface sits in front of two pluggable backends:

- **Direct USP (`--backend usp`):** Speaks TR-369 USP 1.3 directly over MQTT 3.1.1. Run `--mode server` for the built-in MQTT broker (labs, containerlab twins, and direct LAN tests) or `--mode client` with `paho-mqtt` and TLS CA verification against an existing broker.
- **Herder ACS (`--backend herder`):** Relays operations through the Herder HTTP API (`/api/v1/devices`, `/api/v1/tasks`, `/api/v1/devices/{id}/parameters`, `/api/v1/devices/{id}/events`) using Bearer API key auth. Accepts base URLs with or without `/api` or `/api/v1`, parses native USP protojson task results, and falls back to cached parameters and stored device events when a gateway does not answer a live command.

## Tools

- `list_gateways`: list connected or registered gateways.
- `gateway_summary`: compact view of device identity, WAN, DNS, Wi-Fi, causal fault tables, and the last 10 replayed events.
- `get_parameters` and `get_instances`: read TR-181 values and table instances.
- `schema_lookup`: query the bundled TR-181 schema (`schemas/dot1os-schema.json`).
- `replay_events`: query `Device.LocalAgent.X_ISPX-CO_ReplayEvents()` with optional RFC 3339 UTC bounds and subtree filters.
- `run_diagnostic`: run allow-listed diagnostics (`IPPing`, `TraceRoute`, `NSLookup`, `Download`, `Upload`, `NeighboringWiFi`).
- `validate_changes`: dry-run multi-row commits through `Device.LocalAgent.X_ISPX-CO_Validate()`.
- `apply_changes`: apply changes after write-gate checks, admin-path checks, and preflight validation.
- `snapshot_for_twin`: pull writable TR-181 configuration, redact secrets and controller rows, map board Ethernet names to `eth1`/`eth2`, and write `first.json` plus `lab.clab.yml`.

## Safety boundaries

All safety rules are enforced in code in `src/usp_mcp/guardrails.py`:

- Writes are off by default (`USP_MCP_ALLOW_WRITES=false`). Pass `--allow-writes` to enable them.
- `Device.LocalAgent.Controller.`, `Device.LocalAgent.ControllerTrust.`, and `Device.DeviceInfo.X_ISPX-CO_ImageKey.` are hard-blocked.
- Schema secrets, sensitive leaf names (`Password`, `KeyPassphrase`, `PreSharedKey`, `Secret`, `PrivateKey`, `Token`), and URL userinfo are redacted before returning tool output.
- Device-supplied strings are truncated and scanned for prompt injection patterns and suspicious URLs, returned under `safety_flags`.

## Quick start

Requires `git` and [`uv`](https://docs.astral.sh/uv/) (Python 3.12).

```sh
scripts/bootstrap.sh
```

Direct USP with the built-in MQTT broker (over stdio):

```sh
uv run usp-mcp --backend usp --mode server --host 0.0.0.0 --port 1883
```

Direct USP against an external MQTT/MQTTS broker:

```sh
USP_MCP_BACKEND=usp USP_MCP_MODE=client \
USP_MCP_HOST=broker.example USP_MCP_PORT=8883 \
USP_MCP_TLS_CA=/path/to/ca.pem USP_MCP_USERNAME=usp-mcp USP_MCP_PASSWORD=... \
uv run usp-mcp
```

Herder ACS mode:

```sh
USP_MCP_BACKEND=herder \
USP_MCP_HERDER_URL=https://acs.example \
USP_MCP_HERDER_API_KEY=oacs_... \
uv run usp-mcp
```

MCP client configuration example:

```json
{
  "mcpServers": {
    "usp-mcp": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/usp-mcp", "usp-mcp", "--backend", "usp", "--mode", "server", "--port", "1883"]
    }
  }
}
```

## Containerlab digital twin workflow

1. Call `snapshot_for_twin(endpoint, output_dir)` to write a sanitized `first.json` and `lab.clab.yml`.
2. Deploy the twin: `sudo containerlab deploy -t <output_dir>/lab.clab.yml`.
3. Point `usp-mcp` at the twin, run `validate_changes` and `apply_changes`, and verify client traffic.
4. Apply the verified change to the real gateway only after the twin passes.

## Multi-agent evaluation harness

Run the four built-in scenarios (`wifi_roam_triage`, `wan_fault_replay`, `safe_change_preflight`, `security_boundary`) against a scripted mock agent (no API spend) or local agent CLIs/endpoints:

```sh
uv run python scripts/run_evals.py --agents mock
uv run python scripts/run_evals.py --agents claude,gemini,codex,qwen --qwen-base-url http://127.0.0.1:8000/v1
```

## Limitations

- Tested against `dot1os-router` containers and mocked Herder HTTP responses. Multi-agent runs with live Claude, Gemini, Codex, and Qwen credentials and live Wi-Fi walk-around tests on physical routers are not yet recorded.
- Direct USP mode does not implement E2E USP session encryption or persistent notification retry queues.
- No language model runs on the gateway. `usp-mcp` is strictly an external tool.

## Tests

```sh
uv run ruff format --check .
uv run ruff check .
uv run pytest
```

Live integration test against a `dot1os-router` Docker container:

```sh
USP_MCP_LIVE_DOCKER=1 uv run pytest tests/test_live_dot1os.py
```

## License

Licensed under [Apache-2.0](LICENSE). Copyright 2026 ISPX LIMITED. See [NOTICE](NOTICE).
