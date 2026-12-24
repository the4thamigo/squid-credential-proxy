"""Entry point: load the policy, bind port, read environment, serve."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os

from sentinel_icap.policy import PolicyError, load_policy
from sentinel_icap.server import Config, serve

logger = logging.getLogger("sentinel_icap")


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
        "--config",
        default=os.environ.get("SENTINEL_ICAP_CONFIG"),
        metavar="PATH",
        help="path to the TOML policy file (default: $SENTINEL_ICAP_CONFIG; "
        "required)",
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
    if not args.config:
        logger.error(
            "no policy file given: pass --config PATH or set SENTINEL_ICAP_CONFIG"
        )
        return 2
    try:
        policy = load_policy(args.config)
    except PolicyError as error:
        logger.error("%s", error)
        return 2
    logger.info("loaded policy from %s (%d hosts)", args.config, len(policy.hosts))
    config = Config(
        policy=policy,
        host=args.host,
        port=args.port,
        service=args.service,
    )
    try:
        asyncio.run(serve(config))
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
