"""Command-line entrypoint for usp-mcp."""

from __future__ import annotations

import argparse
import os
from typing import Literal

from usp_mcp.backends.base import GatewayBackend
from usp_mcp.backends.herder import HerderBackend
from usp_mcp.backends.usp_direct import UspDirectBackend
from usp_mcp.schema import SchemaIndex
from usp_mcp.server import BridgeConfig, build_server


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.environ.get(name, "")
    if not val:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="External TR-369 USP-to-MCP bridge.")
    parser.add_argument("--backend", choices=("usp", "herder"), default=os.environ.get("USP_MCP_BACKEND", "usp"))
    parser.add_argument("--mode", choices=("server", "client"), default=os.environ.get("USP_MCP_MODE", "server"))
    parser.add_argument("--host", default=os.environ.get("USP_MCP_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("USP_MCP_PORT", "1883")))
    parser.add_argument("--tls-ca", default=os.environ.get("USP_MCP_TLS_CA") or None)
    parser.add_argument("--username", default=os.environ.get("USP_MCP_USERNAME") or None)
    parser.add_argument("--password", default=os.environ.get("USP_MCP_PASSWORD") or None)
    parser.add_argument("--controller-id", default=os.environ.get("USP_MCP_CONTROLLER_ID", "self::usp-mcp"))
    parser.add_argument("--herder-url", default=os.environ.get("USP_MCP_HERDER_URL") or None)
    parser.add_argument("--herder-api-key", default=os.environ.get("USP_MCP_HERDER_API_KEY") or None)
    parser.add_argument("--timeout", type=float, default=float(os.environ.get("USP_MCP_TIMEOUT", "15")))
    parser.add_argument("--schema-path", default=os.environ.get("USP_MCP_SCHEMA_PATH") or None)
    parser.add_argument("--allow-writes", action="store_true", default=_env_bool("USP_MCP_ALLOW_WRITES", False))
    parser.add_argument("--transport", choices=("stdio", "streamable-http"), default="stdio")
    return parser.parse_args(argv)


def _make_backend(args: argparse.Namespace) -> GatewayBackend:
    if args.backend == "herder":
        if not args.herder_url:
            raise SystemExit("error: --herder-url or USP_MCP_HERDER_URL is required when --backend=herder")
        return HerderBackend(
            base_url=args.herder_url,
            api_key=args.herder_api_key,
            request_timeout=args.timeout,
        )
    return UspDirectBackend(
        controller_id=args.controller_id,
        mode=args.mode,
        host=args.host,
        port=args.port,
        tls_ca=args.tls_ca,
        username=args.username,
        password=args.password,
        request_timeout=args.timeout,
    )


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    backend = _make_backend(args)
    schema = SchemaIndex.from_file(args.schema_path)
    config = BridgeConfig(allow_writes=args.allow_writes, twin_controller_id=args.controller_id)
    mcp = build_server(backend, schema=schema, config=config)
    transport: Literal["stdio", "streamable-http"] = args.transport
    mcp.run(transport=transport)


if __name__ == "__main__":
    main()
