"""Entry point for the voicebox backend.

Imports the configured FastAPI app and provides a ``python -m backend.main``
entry point for development.
"""

import argparse
import uvicorn

from .app import app  # noqa: F401 -- re-export for uvicorn "backend.main:app"
from . import config, database


def _announce_auth(host: str, port: int) -> None:
    """Log the API token / auth posture and warn loudly on remote binds."""
    import logging

    from .security import get_or_create_token

    logger = logging.getLogger("backend.main")
    if config.is_auth_required():
        token = get_or_create_token()
        if not config._host_is_loopback(host):
            logger.warning(
                "REMOTE BIND (%s:%s): the API is reachable off-host. Auth is "
                "ENFORCED. Put it behind a reverse proxy / VPN (Tailscale) — "
                "see docs/overview/remote-mode.",
                host,
                port,
            )
        logger.info("API auth required. Token: %s", token)
        logger.info(
            "Clients must send 'Authorization: Bearer <token>' (or ?token=)."
        )
    else:
        logger.info("API auth not required (loopback bind). Set "
                    "VOICEBOX_REQUIRE_AUTH=1 to enforce a token locally.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="voicebox backend server")
    parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Host to bind to (use 0.0.0.0 for remote access)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port to bind to",
    )
    parser.add_argument(
        "--data-dir",
        type=str,
        default=None,
        help="Data directory for database, profiles, and generated audio",
    )
    args = parser.parse_args()

    if args.data_dir:
        config.set_data_dir(args.data_dir)

    config.set_bind_host(args.host)
    _announce_auth(args.host, args.port)

    database.init_db()

    uvicorn.run(
        "backend.main:app",
        host=args.host,
        port=args.port,
        reload=False,
    )
