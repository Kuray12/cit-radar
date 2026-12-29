#!/usr/bin/env python3
"""Create .env from .env.example with random secrets. Needs only the Python standard library."""

import argparse
import os
import re
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-url", default="http://localhost:8088", help="address people open in the browser")
    parser.add_argument("--bind", default="127.0.0.1", help="interface to publish on; 0.0.0.0 serves the network")
    parser.add_argument("--port", default="8088")
    args = parser.parse_args()
    if not re.fullmatch(r"https?://[A-Za-z0-9.\-:\[\]]+", args.public_url.rstrip("/")):
        sys.exit("--public-url must look like https://radar.example.com")
    target = ROOT / ".env"
    if target.exists():
        sys.exit(".env already exists. It holds the encryption key, so it is never overwritten.")
    values = {
        "CITRADAR_PUBLIC_URL": args.public_url.rstrip("/"),
        "HTTP_BIND": args.bind,
        "HTTP_PORT": args.port,
        "CITRADAR_COOKIE_SECURE": str(args.public_url.startswith("https://")).lower(),
        "CITRADAR_SECRET_KEY": secrets.token_urlsafe(48),
        "POSTGRES_PASSWORD": secrets.token_urlsafe(24),
        "REDIS_PASSWORD": secrets.token_urlsafe(24),
    }
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    for key, value in values.items():
        text, n = re.subn(rf"(?m)^{key}=.*$", lambda _: f"{key}={value}", text)
        if n != 1:
            sys.exit(f"{key} is missing from .env.example")
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print(f"Created {target}. Keep a copy in a safe place: backups cannot be fully restored without it.")


if __name__ == "__main__":
    main()
