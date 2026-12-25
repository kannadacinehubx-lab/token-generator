import base64
import hmac
import html
import pickle
import sys
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import List, Optional
from urllib.parse import parse_qs, urlparse

import requests
from google.oauth2.credentials import Credentials

_ROOT = str(Path(__file__).resolve().parent.parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from api._lib.oauth_utils import (
    GOOGLE_TOKEN_URI,
    build_set_cookie_header,
    decode_session,
    get_cookie_value,
    get_default_scopes,
    get_env_credentials,
    get_redirect_uri,
    is_env_configured,
    json_for_script,
    render_error_page,
    send_security_headers,
)


def _render_success_page(
    token_b64: str,
    token_json: str,
    pickle_size: int,
    scopes: List[str],
    has_refresh_token: bool,
    expiry_str: str,
    auto_download: bool = True,
    direct_mode_note: bool = False,
) -> bytes:
    scope_items = "".join(
        f"<li><code>{html.escape(scope)}</code></li>" for scope in scopes
    )
    refresh_badge = (
        '<span class="pill ok">Present</span>'
        if has_refresh_token
        else '<span class="pill warn">Missing</span>'
    )
    refresh_warning = (
        ""
        if has_refresh_token
        else (
            '<div class="warn-box">'
            "<strong>Heads up:</strong> Google did not return a refresh token. "
            "Remove this app's access at "
            '<a href="https://myaccount.google.com/permissions" target="_blank" rel="noopener noreferrer">'
            "myaccount.google.com/permissions</a> and run the generator again so your token can auto-refresh."
            "</div>"
        )
    )

    direct_notice = (
        '<div class="warn-box">'
        "<strong>Direct OAuth link used:</strong> No CSRF <code>state</code> cookie was present, "
        "so auto-download is paused. Click <strong>Download token.pickle</strong> above if you started this sign-in yourself."
        "</div>"
        if direct_mode_note
        else ""
    )

    subtitle_text = (
        "Your download should start automatically. Keep this file private — it grants access to the authorized Google scopes. "
        "The temporary OAuth session cookie has already been cleared."
        if auto_download
        else "Click Download token.pickle below to save your credentials. Keep this file private — it grants access to the authorized Google scopes."
    )

    js_token_b64 = json_for_script(token_b64)
    js_token_json = json_for_script(token_json)
    js_auto_download = "true" if auto_download else "false"
    safe_expiry = html.escape(expiry_str)

    page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>token.pickle Ready — Token Pickle Generator</title>
  <style>
    :root {{ color-scheme: dark; }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      padding: 36px 20px 60px;
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(circle at top, #1b2238 0%, #0b0f19 55%);
      color: #e5e7eb;
    }}
    .container {{
      max-width: 720px;
      margin: 0 auto;
    }}
    .card {{
      background: rgba(17, 24, 39, 0.92);
      border: 1px solid rgba(255, 255, 255, 0.09);
      border-radius: 16px;
      padding: 28px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
    }}
    .top-badge {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 12px;
      border-radius: 999px;
      background: rgba(16, 185, 129, 0.16);
      color: #6ee7b7;
      font-size: 12px;
      font-weight: 600;
      margin-bottom: 12px;
    }}
    h1 {{ margin: 0 0 8px; font-size: 26px; color: #fff; }}
    .sub {{ margin: 0 0 22px; color: #94a3b8; font-size: 14px; line-height: 1.5; }}
    .actions {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 22px;
    }}
    .btn {{
      appearance: none;
      border: 1px solid transparent;
      border-radius: 10px;
      padding: 11px 16px;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      transition: background 0.15s ease, border-color 0.15s ease;
    }}
    .btn-primary {{ background: #10b981; color: #052e16; }}
    .btn-primary:hover {{ background: #34d399; }}
    .btn-secondary {{
      background: rgba(255, 255, 255, 0.06);
      border-color: rgba(255, 255, 255, 0.14);
      color: #e2e8f0;
    }}
    .btn-secondary:hover {{ background: rgba(255, 255, 255, 0.11); }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }}
    .stat {{
      padding: 12px 14px;
      border-radius: 12px;
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid rgba(255, 255, 255, 0.07);
    }}
    .stat-label {{ font-size: 12px; color: #94a3b8; margin-bottom: 4px; }}
    .stat-value {{ font-size: 14px; font-weight: 600; color: #f8fafc; word-break: break-word; }}
    .pill {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
    }}
    .pill.ok {{ background: rgba(16, 185, 129, 0.18); color: #6ee7b7; }}
    .pill.warn {{ background: rgba(245, 158, 11, 0.18); color: #fcd34d; }}
    .warn-box {{
      margin-bottom: 18px;
      padding: 12px 14px;
      border-radius: 10px;
      background: rgba(245, 158, 11, 0.12);
      border: 1px solid rgba(245, 158, 11, 0.35);
      color: #fde68a;
      font-size: 13px;
      line-height: 1.5;
    }}
    .warn-box a {{ color: #fff; }}
    h2 {{
      margin: 22px 0 8px;
      font-size: 14px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: #94a3b8;
    }}
    ul.scopes {{
      margin: 0;
      padding-left: 18px;
      color: #cbd5e1;
      font-size: 13px;
      line-height: 1.7;
    }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12.5px;
      color: #c7d2fe;
      word-break: break-all;
    }}
    pre {{
      margin: 0;
      padding: 14px;
      border-radius: 12px;
      background: #070a12;
      border: 1px solid rgba(255, 255, 255, 0.08);
      overflow-x: auto;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12.5px;
      line-height: 1.55;
      color: #e2e8f0;
    }}
    .toast {{
      margin-left: 4px;
      font-size: 13px;
      color: #6ee7b7;
      min-height: 18px;
    }}
    .footer-note {{
      margin-top: 18px;
      font-size: 12.5px;
      color: #64748b;
      line-height: 1.5;
    }}
  </style>
</head>
<body>
  <main class="container">
    <section class="card">
      <div class="top-badge">Authorized Successfully</div>
      <h1>Your <code>token.pickle</code> is ready</h1>
      <p class="sub">
        {subtitle_text}
      </p>

      <div class="actions">
        <button class="btn btn-primary" id="downloadPickleBtn" type="button">Download token.pickle</button>
        <button class="btn btn-secondary" id="copyB64Btn" type="button">Copy Base64</button>
        <button class="btn btn-secondary" id="downloadJsonBtn" type="button">Download token.json</button>
        <button class="btn btn-secondary" id="copyJsonBtn" type="button">Copy token.json</button>
        <a class="btn btn-secondary" href="/">Generate Another</a>
      </div>
      <div class="toast" id="toast" role="status" aria-live="polite"></div>

      {direct_notice}
      {refresh_warning}

      <div class="grid">
        <div class="stat">
          <div class="stat-label">Refresh Token</div>
          <div class="stat-value">{refresh_badge}</div>
        </div>
        <div class="stat">
          <div class="stat-label">Pickle Size</div>
          <div class="stat-value">{pickle_size} bytes (protocol 4)</div>
        </div>
        <div class="stat">
          <div class="stat-label">Access Token Expiry (UTC)</div>
          <div class="stat-value">{safe_expiry}</div>
        </div>
      </div>

      <h2>Granted Scopes</h2>
      <ul class="scopes">{scope_items}</ul>

      <h2>Use in Python</h2>
      <pre><code>import pickle
from google.auth.transport.requests import Request
from googleapiclient.discovery import build

with open("token.pickle", "rb") as f:
    credentials = pickle.load(f)

if credentials.expired and credentials.refresh_token:
    credentials.refresh(Request())

drive = build("drive", "v3", credentials=credentials)
youtube = build("youtube", "v3", credentials=credentials)</code></pre>

      <p class="footer-note">
        Tip: If your Google Cloud OAuth consent screen is in <strong>Testing</strong> mode, the refresh token expires after 7 days.
        Publish the app to <strong>In production</strong> to avoid weekly re-authentication.
      </p>
    </section>
  </main>

  <script>
    const TOKEN_B64 = {js_token_b64};
    const TOKEN_JSON = {js_token_json};
    const AUTO_DOWNLOAD = {js_auto_download};
    const toast = document.getElementById("toast");

    function showToast(msg) {{
      toast.textContent = msg;
      setTimeout(() => {{ if (toast.textContent === msg) toast.textContent = ""; }}, 2600);
    }}

    function base64ToUint8Array(b64) {{
      const binary = atob(b64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) {{
        bytes[i] = binary.charCodeAt(i);
      }}
      return bytes;
    }}

    function triggerDownload(blob, filename) {{
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }}

    function downloadPickle() {{
      const blob = new Blob([base64ToUint8Array(TOKEN_B64)], {{ type: "application/octet-stream" }});
      triggerDownload(blob, "token.pickle");
    }}

    document.getElementById("downloadPickleBtn").addEventListener("click", () => {{
      downloadPickle();
      showToast("Downloaded token.pickle");
    }});

    document.getElementById("downloadJsonBtn").addEventListener("click", () => {{
      const blob = new Blob([TOKEN_JSON], {{ type: "application/json" }});
      triggerDownload(blob, "token.json");
      showToast("Downloaded token.json");
    }});

    document.getElementById("copyB64Btn").addEventListener("click", async () => {{
      await navigator.clipboard.writeText(TOKEN_B64);
      showToast("Copied token.pickle Base64 to clipboard");
    }});

    document.getElementById("copyJsonBtn").addEventListener("click", async () => {{
      await navigator.clipboard.writeText(TOKEN_JSON);
      showToast("Copied token.json to clipboard");
    }});

    // Scrub one-time OAuth code from URL bar and auto-trigger download when state-verified
    if (window.history && window.history.replaceState) {{
      window.history.replaceState({{}}, document.title, "/oauth");
    }}
    if (AUTO_DOWNLOAD) {{
      window.addEventListener("DOMContentLoaded", () => {{
        downloadPickle();
      }});
    }}
  </script>
</body>
</html>"""
    return page.encode("utf-8")


class handler(BaseHTTPRequestHandler):
    def _send_html(self, status_code: int, body: bytes, clear_cookie_secure: bool):
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header(
            "Set-Cookie",
            build_set_cookie_header("", secure=clear_cookie_secure, max_age=0),
        )
        send_security_headers(self)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        redirect_uri_now = get_redirect_uri(self.headers)
        is_https = redirect_uri_now.startswith("https://")
        query = parse_qs(urlparse(self.path).query)

        if "error" in query:
            err = query["error"][0]
            desc = query.get("error_description", [""])[0]
            message = f"Google returned an error: {err}" + (f" ({desc})" if desc else "")
            self._send_html(
                400,
                render_error_page("Authorization Denied", message),
                clear_cookie_secure=is_https,
            )
            return

        code = query.get("code", [""])[0].strip()
        returned_state = query.get("state", [""])[0].strip()
        if not code:
            self._send_html(
                400,
                render_error_page(
                    "Invalid Callback",
                    "Missing authorization code parameter from Google.",
                ),
                clear_cookie_secure=is_https,
            )
            return

        raw_cookie = get_cookie_value(self.headers)
        direct_mode = False

        if not returned_state and not raw_cookie and is_env_configured():
            # Allow bookmarkable direct Google OAuth URLs when server env vars are configured
            client_id, client_secret = get_env_credentials()
            redirect_uri = redirect_uri_now
            returned_scopes = query.get("scope", [""])[0].strip().split()
            scopes = returned_scopes if returned_scopes else get_default_scopes()
            direct_mode = True
        else:
            if not returned_state:
                self._send_html(
                    400,
                    render_error_page(
                        "Missing Session State",
                        "No CSRF state parameter or session cookie was found.",
                        "Start from the home page, or set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in Vercel Environment Variables to use direct Google OAuth URLs.",
                    ),
                    clear_cookie_secure=is_https,
                )
                return

            session, err = decode_session(raw_cookie or "")
            if err or session is None:
                self._send_html(
                    400,
                    render_error_page("Session Error", err or "Invalid session."),
                    clear_cookie_secure=is_https,
                )
                return

            expected_state = str(session.get("state", ""))
            if not expected_state or not hmac.compare_digest(
                returned_state.encode("utf-8"), expected_state.encode("utf-8")
            ):
                self._send_html(
                    400,
                    render_error_page(
                        "State Mismatch",
                        "CSRF state check failed. Please start the authorization flow again.",
                    ),
                    clear_cookie_secure=is_https,
                )
                return

            use_env = bool(session.get("use_env"))
            if use_env:
                client_id, client_secret = get_env_credentials()
            else:
                client_id = str(session.get("client_id", "")).strip()
                client_secret = str(session.get("client_secret", "")).strip()

            redirect_uri = str(session.get("redirect_uri") or redirect_uri_now)
            scopes = list(session.get("scopes") or [])

        if not client_id or not client_secret:
            self._send_html(
                400,
                render_error_page(
                    "Missing Credentials",
                    "OAuth Client ID or Client Secret was not available during callback.",
                ),
                clear_cookie_secure=is_https,
            )
            return

        try:
            resp = requests.post(
                GOOGLE_TOKEN_URI,
                data={
                    "code": code,
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "redirect_uri": redirect_uri,
                    "grant_type": "authorization_code",
                },
                timeout=15,
            )
            token_data = resp.json()
        except Exception as exc:
            self._send_html(
                502,
                render_error_page(
                    "Token Exchange Failed",
                    f"Could not exchange the authorization code with Google: {exc}",
                ),
                clear_cookie_secure=is_https,
            )
            return

        if resp.status_code != 200 or "access_token" not in token_data:
            err_code = token_data.get("error", f"HTTP {resp.status_code}")
            err_desc = token_data.get("error_description", "No details returned by Google.")
            self._send_html(
                400,
                render_error_page(
                    "Token Exchange Error",
                    f"{err_code}: {err_desc}",
                    f"Make sure your OAuth client is a Web application and {redirect_uri} is listed under Authorized redirect URIs.",
                ),
                clear_cookie_secure=is_https,
            )
            return

        granted_scopes = (
            token_data["scope"].split() if token_data.get("scope") else scopes
        )
        expires_in: Optional[int] = token_data.get("expires_in")
        expiry = None
        expiry_str = "Unknown"
        if expires_in is not None:
            expiry = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(
                seconds=int(expires_in)
            )
            expiry_str = expiry.strftime("%Y-%m-%d %H:%M:%S UTC")

        credentials = Credentials(
            token=token_data["access_token"],
            refresh_token=token_data.get("refresh_token"),
            token_uri=GOOGLE_TOKEN_URI,
            client_id=client_id,
            client_secret=client_secret,
            scopes=granted_scopes,
            expiry=expiry,
        )

        pickled_bytes = pickle.dumps(credentials, protocol=4)
        token_b64 = base64.b64encode(pickled_bytes).decode("ascii")
        token_json = credentials.to_json()

        self._send_html(
            200,
            _render_success_page(
                token_b64=token_b64,
                token_json=token_json,
                pickle_size=len(pickled_bytes),
                scopes=granted_scopes,
                has_refresh_token=bool(credentials.refresh_token),
                expiry_str=expiry_str,
                auto_download=not direct_mode,
                direct_mode_note=direct_mode,
            ),
            clear_cookie_secure=is_https,
        )
