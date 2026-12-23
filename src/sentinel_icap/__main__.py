"""Entry point: bind port, read environment, start the ICAP server."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os

from sentinel_icap.server import Config, serve


def port_number(value: str) -> int:
    """argparse type for a TCP port."""
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a port number: {value!r}") from None
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port out of range: {port}")
    return port


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-icap",
        description="ICAP credential substitution service for Squid.",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("SENTINEL_ICAP_HOST", "127.0.0.1"),
        help="address to bind (default: 127.0.0.1; the service has no auth "
        "and handles secrets, so keep it on loopback)",
    )
    parser.add_argument(
        "--port",
        type=port_number,
        default=port_number(os.environ.get("SENTINEL_ICAP_PORT", "1344")),
        help="port to bind (default: 1344)",
    )
    parser.add_argument(
        "--service",
        default=os.environ.get("SENTINEL_ICAP_SERVICE", "sentinel"),
        help="ICAP service path without the leading slash (default: sentinel)",
    )
    parser.add_argument(
        "--log-level",
        default=os.environ.get("SENTINEL_ICAP_LOG_LEVEL", "INFO"),
        help="logging level (default: INFO)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=args.log_level.upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    config = Config(host=args.host, port=args.port, service=args.service)
    try:
        asyncio.run(serve(config))
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
