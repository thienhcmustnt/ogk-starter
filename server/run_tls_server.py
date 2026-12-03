"""
One-Command HTTPS / TLS 1.2+ Launcher for OGK Server (F5).

Automatically generates a lab TLS certificate if missing, sets `OGK_COOKIE_SECURE=true`,
prints the exact LAN URLs + SHA-256 Certificate Pin for Member A's Agent, and starts Uvicorn.

Usage:
    python server/run_tls_server.py
    python server/run_tls_server.py --port 8443 --ip 192.168.1.15
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import ssl
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import uvicorn  # noqa: E402

from server.scripts.generate_tls_cert import (  # noqa: E402
    DEFAULT_CERT_PATH,
    DEFAULT_KEY_PATH,
    DEFAULT_PIN_PATH,
    compute_pem_cert_pin,
    detect_local_lan_ips,
    generate_self_signed_cert,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run OGK Server with TLS 1.2+ enabled")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8443, help="HTTPS port (default: 8443)")
    parser.add_argument("--ip", action="append", default=[], help="Extra LAN/Tailscale IP for cert SAN")
    parser.add_argument("--regen-cert", action="store_true", help="Force regenerate TLS certificate")
    args = parser.parse_args()

    if args.regen_cert or not DEFAULT_CERT_PATH.exists() or not DEFAULT_KEY_PATH.exists():
        _, _, pin = generate_self_signed_cert(extra_ips=args.ip)
    else:
        pin = compute_pem_cert_pin(DEFAULT_CERT_PATH)
        DEFAULT_PIN_PATH.write_text(pin + "\n", encoding="utf-8")

    # Enforce Secure flag on session & CSRF cookies over HTTPS (F5)
    os.environ["OGK_COOKIE_SECURE"] = "true"

    lan_ips = list(dict.fromkeys([*detect_local_lan_ips(), *args.ip]))
    primary_ip = lan_ips[0] if lan_ips else "127.0.0.1"

    print("=" * 72)
    print("OGK HTTPS (TLS 1.2+) Server Starting")
    print(f"  Dashboard (Local)  : https://127.0.0.1:{args.port}/")
    print(f"  Dashboard (Phone)  : https://{primary_ip}:{args.port}/")
    print(f"  OpenAPI Docs       : https://{primary_ip}:{args.port}/docs")
    print(f"  SHA-256 Cert Pin   : {pin}")
    print("  Enroll Agent Cmd   :")
    print(
        f"    python -m agent.service.windows_service "
        f"--server https://{primary_ip}:{args.port} --cert-pin {pin} --enroll <CODE>"
    )
    print("=" * 72)

    # Suppress benign Windows ProactorEventLoop WinError 10054 noise when TLS peers disconnect abruptly
    if sys.platform == "win32":
        class _IgnoreWinResetFilter(logging.Filter):
            def filter(self, record: logging.LogRecord) -> bool:
                msg = record.getMessage()
                if "_ProactorBasePipeTransport._call_connection_lost" in msg:
                    return False
                if record.exc_info and isinstance(record.exc_info[1], ConnectionResetError):
                    return False
                return True

        logging.getLogger("asyncio").addFilter(_IgnoreWinResetFilter())

    uvicorn.run(
        "server.app.main:app",
        host=args.host,
        port=args.port,
        ssl_keyfile=str(DEFAULT_KEY_PATH),
        ssl_certfile=str(DEFAULT_CERT_PATH),
        ssl_version=ssl.PROTOCOL_TLS_SERVER,
    )


if __name__ == "__main__":
    main()
