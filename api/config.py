import json
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

_ROOT = str(Path(__file__).resolve().parent.parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from api._lib.oauth_utils import (
    get_default_scopes,
    get_env_credentials,
    get_redirect_uri,
    is_env_configured,
    send_security_headers,
)


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        env_configured = is_env_configured()
        env_client_id, _ = get_env_credentials()
        payload = {
            "env_configured": env_configured,
            "client_id": env_client_id if env_configured else "",
            "redirect_uri": get_redirect_uri(self.headers),
            "default_scopes": get_default_scopes(),
        }
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        send_security_headers(self)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
