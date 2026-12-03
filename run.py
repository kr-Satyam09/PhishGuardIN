"""Cloud entrypoint: starts an optional HTTP health-check server if PORT is set, then runs the bot."""

import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from scam_explainer.bot.telegram_app import main


class _HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"PhishGuardINBot is running.")

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return  # Keep cloud logs clean


def _start_health_server_if_needed() -> None:
    port_raw = os.environ.get("PORT", "").strip()
    if not port_raw.isdigit():
        return
    port = int(port_raw)
    server = HTTPServer(("0.0.0.0", port), _HealthHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()


if __name__ == "__main__":
    _start_health_server_if_needed()
    main()