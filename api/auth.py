import secrets
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

_ROOT = str(Path(__file__).resolve().parent.parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from api._lib.oauth_utils import (
    GOOGLE_AUTH_URI,
    build_set_cookie_header,
    encode_session,
    get_default_scopes,
    get_env_credentials,
    get_redirect_uri,
    is_env_configured,
    normalize_scopes,
    render_error_page,
    send_security_headers,
)


class handler(BaseHTTPRequestHandler):
    def _send_html(self, status_code: int, body: bytes):
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        send_security_headers(self)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_html(
                400,
                render_error_page("Invalid Request", "Could not parse Content-Length header."),
            )
            return

        if content_length > 65536:
            self._send_html(
                413,
                render_error_page("Request Too Large", "Form payload exceeded allowed size."),
            )
            return

        raw_body = self.rfile.read(content_length).decode("utf-8", errors="replace")
        form = parse_qs(raw_body, keep_blank_values=True)

        use_env_flag = form.get("use_env", ["0"])[0] == "1"
        form_client_id = form.get("client_id", [""])[0].strip()
        form_client_secret = form.get("client_secret", [""])[0].strip()
        env_client_id, env_client_secret = get_env_credentials()

        using_env = False
        if use_env_flag and is_env_configured():
            client_id = env_client_id
            client_secret = env_client_secret
            using_env = True
        elif not form_client_id and not form_client_secret and is_env_configured():
            client_id = env_client_id
            client_secret = env_client_secret
            using_env = True
        else:
            client_id = form_client_id
            client_secret = form_client_secret

        if not client_id or not client_secret:
            self._send_html(
                400,
                render_error_page(
                    "Missing Credentials",
                    "Please enter both your Google OAuth Client ID and Client Secret, or upload your credentials.json file.",
                    "You can also configure GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in Vercel Environment Variables.",
                ),
            )
            return

        scopes = normalize_scopes(
            form.get("scopes", []),
            form.get("custom_scopes", [""])[0],
        )
        if not scopes:
            self._send_html(
                400,
                render_error_page(
                    "No Scopes Selected",
                    "Select at least one Google API scope before continuing.",
                ),
            )
            return

        redirect_uri = get_redirect_uri(self.headers)
        state = secrets.token_urlsafe(24)

        session_payload = {
            "state": state,
            "scopes": scopes,
            "redirect_uri": redirect_uri,
            "use_env": using_env,
        }
        if not using_env:
            session_payload["client_id"] = client_id
            session_payload["client_secret"] = client_secret

        cookie_value = encode_session(session_payload)
        if len(cookie_value) > 3800:
            self._send_html(
                400,
                render_error_page(
                    "Session Payload Too Large",
                    "The selected scopes and credentials exceed the browser cookie size limit.",
                    "Remove extra scopes or set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET as Vercel Environment Variables.",
                ),
            )
            return

        params = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(scopes),
            "access_type": "offline",
            "prompt": "consent",
            "state": state,
        }
        auth_url = f"{GOOGLE_AUTH_URI}?{urlencode(params)}"
        is_https = redirect_uri.startswith("https://")

        self.send_response(302)
        self.send_header("Location", auth_url)
        self.send_header(
            "Set-Cookie",
            build_set_cookie_header(cookie_value, secure=is_https),
        )
        send_security_headers(self)
        self.end_headers()

    def do_GET(self):
        if not is_env_configured():
            self.send_response(302)
            self.send_header("Location", "/")
            send_security_headers(self)
            self.end_headers()
            return

        query = parse_qs(urlparse(self.path).query)
        raw_scopes = query.get("scope", [])
        scopes = normalize_scopes(raw_scopes) if raw_scopes else get_default_scopes()
        if not scopes:
            scopes = get_default_scopes()

        env_client_id, _ = get_env_credentials()
        redirect_uri = get_redirect_uri(self.headers)
        state = secrets.token_urlsafe(24)

        session_payload = {
            "state": state,
            "scopes": scopes,
            "redirect_uri": redirect_uri,
            "use_env": True,
        }
        cookie_value = encode_session(session_payload)
        params = {
            "client_id": env_client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(scopes),
            "access_type": "offline",
            "prompt": "consent",
            "state": state,
        }
        auth_url = f"{GOOGLE_AUTH_URI}?{urlencode(params)}"
        is_https = redirect_uri.startswith("https://")

        self.send_response(302)
        self.send_header("Location", auth_url)
        self.send_header(
            "Set-Cookie",
            build_set_cookie_header(cookie_value, secure=is_https),
        )
        send_security_headers(self)
        self.end_headers()
