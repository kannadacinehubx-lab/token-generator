import base64
import hashlib
import hmac
import html
import json
import os
import time
from http.cookies import SimpleCookie
from typing import Any, Dict, List, Optional, Tuple

GOOGLE_AUTH_URI = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token"
COOKIE_NAME = "oauth_session"
SESSION_TTL_SECONDS = 600

DEFAULT_SCOPES = [
    "https://www.googleapis.com/auth/drive",
    "https://www.googleapis.com/auth/youtube.upload",
    "https://www.googleapis.com/auth/youtube.readonly",
    "https://www.googleapis.com/auth/youtube.force-ssl",
]


def get_env_credentials() -> Tuple[str, str]:
    client_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    client_secret = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()
    return client_id, client_secret


def is_env_configured() -> bool:
    client_id, client_secret = get_env_credentials()
    return bool(client_id and client_secret)


def get_base_url(headers: Any) -> str:
    app_url = os.environ.get("APP_URL", "").strip().rstrip("/")
    if app_url:
        return app_url

    host = headers.get("x-forwarded-host") or headers.get("host") or "localhost:3000"
    host = host.split(",")[0].strip()

    proto = headers.get("x-forwarded-proto")
    if proto:
        proto = proto.split(",")[0].strip()
    else:
        proto = "http" if host.startswith(("localhost", "127.0.0.1")) else "https"

    return f"{proto}://{host}"


def get_default_scopes() -> List[str]:
    env_scopes = os.environ.get("OAUTH_SCOPES", "").strip()
    if env_scopes:
        parsed = normalize_scopes([], env_scopes)
        if parsed:
            return parsed
    return list(DEFAULT_SCOPES)


def get_redirect_uri(headers: Any) -> str:
    return f"{get_base_url(headers)}/oauth"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _get_signing_secret() -> str:
    return os.environ.get("SESSION_SECRET", "").strip()


def encode_session(payload: Dict[str, Any]) -> str:
    data = dict(payload)
    data["exp"] = int(time.time()) + SESSION_TTL_SECONDS
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    encoded = _b64url_encode(raw)

    secret = _get_signing_secret()
    if secret:
        sig = hmac.new(
            secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256
        ).digest()
        return f"v1.{encoded}.{_b64url_encode(sig)}"

    return f"v0.{encoded}"


def decode_session(cookie_value: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not cookie_value:
        return None, "Missing OAuth session cookie. Please start again from the home page."

    parts = cookie_value.split(".")
    secret = _get_signing_secret()

    if parts[0] == "v1":
        if len(parts) != 3:
            return None, "Invalid session cookie format."
        _, encoded, sig_b64 = parts
        if not secret:
            return None, "Server configuration changed (missing SESSION_SECRET). Please retry."
        expected_sig = _b64url_encode(
            hmac.new(
                secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256
            ).digest()
        )
        if not hmac.compare_digest(
            sig_b64.encode("utf-8"), expected_sig.encode("utf-8")
        ):
            return None, "Session cookie signature verification failed."
    elif parts[0] == "v0":
        if len(parts) != 2:
            return None, "Invalid session cookie format."
        if secret:
            return None, "Unsigned session cookie rejected."
        _, encoded = parts
    else:
        return None, "Unrecognized session cookie format."

    try:
        data = json.loads(_b64url_decode(encoded).decode("utf-8"))
    except Exception:
        return None, "Failed to decode session cookie."

    if not isinstance(data, dict):
        return None, "Invalid session payload."

    exp = data.get("exp")
    if not isinstance(exp, int) or exp < int(time.time()):
        return None, "OAuth session expired (10 minute limit). Please start again."

    return data, None


def get_cookie_value(headers: Any, name: str = COOKIE_NAME) -> Optional[str]:
    raw_cookie = headers.get("Cookie")
    if not raw_cookie:
        return None
    cookie = SimpleCookie()
    try:
        cookie.load(raw_cookie)
    except Exception:
        return None
    morsel = cookie.get(name)
    return morsel.value if morsel else None


def build_set_cookie_header(value: str, secure: bool, max_age: int = SESSION_TTL_SECONDS) -> str:
    attrs = [
        f"{COOKIE_NAME}={value}",
        "HttpOnly",
        "SameSite=Lax",
        "Path=/oauth",
        f"Max-Age={max_age}",
    ]
    if secure:
        attrs.append("Secure")
    return "; ".join(attrs)


def normalize_scopes(raw_scopes: List[str], custom_scopes: str = "") -> List[str]:
    combined: List[str] = []
    seen = set()

    for entry in raw_scopes:
        for token in entry.replace(",", " ").split():
            scope = token.strip()
            if scope and scope not in seen:
                seen.add(scope)
                combined.append(scope)

    if custom_scopes:
        for token in custom_scopes.replace(",", " ").split():
            scope = token.strip()
            if scope and scope not in seen:
                seen.add(scope)
                combined.append(scope)

    return combined


def json_for_script(value: Any) -> str:
    """Safely serialize a value for inline <script> embedding."""
    return json.dumps(value).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def render_error_page(title: str, message: str, hint: str = "") -> bytes:
    safe_title = html.escape(title)
    safe_message = html.escape(message)
    hint_block = (
        f'<div class="hint">{html.escape(hint)}</div>' if hint else ""
    )
    page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{safe_title} — Token Pickle Generator</title>
  <style>
    :root {{ color-scheme: dark; }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 24px;
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(circle at top, #1b2238 0%, #0b0f19 55%);
      color: #e5e7eb;
    }}
    .card {{
      width: 100%;
      max-width: 560px;
      background: rgba(17, 24, 39, 0.92);
      border: 1px solid rgba(248, 113, 113, 0.35);
      border-radius: 16px;
      padding: 28px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
    }}
    .badge {{
      display: inline-block;
      padding: 4px 10px;
      border-radius: 999px;
      background: rgba(239, 68, 68, 0.16);
      color: #fca5a5;
      font-size: 12px;
      font-weight: 600;
      margin-bottom: 12px;
    }}
    h1 {{ margin: 0 0 10px; font-size: 22px; color: #fff; }}
    p {{ margin: 0; color: #cbd5e1; line-height: 1.55; word-break: break-word; }}
    .hint {{
      margin-top: 16px;
      padding: 12px 14px;
      border-radius: 10px;
      background: rgba(255, 255, 255, 0.04);
      border: 1px solid rgba(255, 255, 255, 0.08);
      color: #94a3b8;
      font-size: 13px;
      line-height: 1.5;
    }}
    .btn {{
      display: inline-block;
      margin-top: 22px;
      padding: 10px 16px;
      border-radius: 10px;
      background: #4f46e5;
      color: #fff;
      text-decoration: none;
      font-weight: 600;
      font-size: 14px;
    }}
    .btn:hover {{ background: #4338ca; }}
  </style>
</head>
<body>
  <main class="card">
    <span class="badge">OAuth Error</span>
    <h1>{safe_title}</h1>
    <p>{safe_message}</p>
    {hint_block}
    <a class="btn" href="/">Back to Generator</a>
  </main>
</body>
</html>"""
    return page.encode("utf-8")


def send_security_headers(handler: Any) -> None:
    handler.send_header("Cache-Control", "no-store, no-cache, must-revalidate, private")
    handler.send_header("Pragma", "no-cache")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Referrer-Policy", "no-referrer")
