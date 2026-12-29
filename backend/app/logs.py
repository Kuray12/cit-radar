"""Structured JSON logs on stdout."""

import logging
import sys

from pythonjsonlogger.json import JsonFormatter

from app.config import get_settings


def setup_logging() -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        JsonFormatter("%(asctime)s %(levelname)s %(name)s %(message)s", rename_fields={"levelname": "level"})
    )
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(get_settings().log_level)
    # httpx logs full URLs at INFO, and some feeds carry their key in the URL path.
    for name in ("httpx", "httpcore", "matplotlib", "fontTools"):
        logging.getLogger(name).setLevel(logging.WARNING)
