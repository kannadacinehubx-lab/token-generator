# Token Pickle Generator (Vercel)

A lightweight, stateless **Vercel** web app that runs Google OAuth 2.0 in the browser and generates a Python-compatible **`token.pickle`** file (plus Base64 and `token.json`).

Pre-configured with the default Google Drive and YouTube scopes:
- `https://www.googleapis.com/auth/drive`
- `https://www.googleapis.com/auth/youtube.upload`
- `https://www.googleapis.com/auth/youtube.readonly`
- `https://www.googleapis.com/auth/youtube.force-ssl`

## Project Structure

```text
token-pickle-generator/
├── api/
│   ├── _lib/
│   │   ├── __init__.py
│   │   └── oauth_utils.py   # Shared session, cookie, CSRF & formatting helpers
│   ├── config.py            # GET /api/config
│   ├── auth.py              # POST /api/auth (starts OAuth flow)
│   └── callback.py          # GET /api/callback (exchanges code & creates token.pickle)
├── public/
│   └── index.html           # Frontend UI
├── requirements.txt         # google-auth, requests
├── vercel.json              # Vercel config & security headers
└── .gitignore
```

## Deploy to Vercel

### Option A: Vercel CLI
```powershell
npm install -g vercel
cd token-pickle-generator
vercel --prod
```

### Option B: GitHub → Vercel
1. Push this folder to a GitHub repository.
2. Import the repository in the Vercel dashboard.
3. Click **Deploy** (Vercel auto-detects `public/` and `api/*.py`).

## Google Cloud Console Setup (Important)

Because OAuth runs on a web URL instead of `localhost`, you must create a **Web application** OAuth client:

1. Open [Google Cloud Console](https://console.cloud.google.com/) and select your project.
2. Under **APIs & Services → Library**, enable:
   - **Google Drive API**
   - **YouTube Data API v3**
3. Under **APIs & Services → OAuth consent screen**:
   - Choose **External** (for personal `@gmail.com` accounts).
   - Add your email under **Test users** (or publish to **In production** to avoid the 7-day Testing refresh token expiry).
4. Under **APIs & Services → Credentials → Create Credentials → OAuth client ID**:
   - Select **Web application** (not Desktop app).
   - Add this exact **Authorized redirect URI**:
     ```text
     https://<your-vercel-domain>/oauth
     ```
5. Copy the **Client ID** and **Client Secret** (or download the JSON file and drop it into the app UI).

## Direct OAuth URL & One-Click `/start`

This app matches the clean `/oauth` redirect pattern:

```text
https://accounts.google.com/o/oauth2/v2/auth?client_id=<CLIENT_ID>&redirect_uri=https%3A%2F%2F<your-vercel-domain>%2Foauth&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fdrive.file&access_type=offline&response_type=code&prompt=consent
```

- **Recommended (CSRF-protected one-click link):** Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in Vercel and visit `https://<your-vercel-domain>/start` (optionally `?scope=https://www.googleapis.com/auth/drive.file`).
- **Direct Google link:** With `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` set in Vercel, a bookmarkable direct Google OAuth URL pointing to `/oauth` also works (auto-download is paused when no `state` cookie is present so you confirm by clicking Download).

## Optional Vercel Environment Variables

For a private personal deployment (so you don't have to paste credentials each time), set these in **Vercel Project Settings → Environment Variables** and redeploy:

| Variable | Description |
| --- | --- |
| `GOOGLE_CLIENT_ID` | Your Web OAuth Client ID (when set with secret, UI hides manual inputs and enables `/start` + direct `/oauth` URLs). |
| `GOOGLE_CLIENT_SECRET` | Your Web OAuth Client Secret. |
| `OAUTH_SCOPES` | Optional default scopes (space or comma separated) for `/start` and direct mode. |
| `SESSION_SECRET` | Random secret string to HMAC-SHA256 sign the temporary OAuth session cookie. |
| `APP_URL` | Optional explicit base URL override (e.g. `https://my-token-app.vercel.app`). |

## Using the Generated `token.pickle`

```python
import pickle
from google.auth.transport.requests import Request
from googleapiclient.discovery import build

with open("token.pickle", "rb") as f:
    credentials = pickle.load(f)

if credentials.expired and credentials.refresh_token:
    credentials.refresh(Request())

drive = build("drive", "v3", credentials=credentials)
youtube = build("youtube", "v3", credentials=credentials)
```

## Notes
- Generated with `pickle.dumps(credentials, protocol=4)` for compatibility across Python 3.4–3.13+.
- Stateless: no database is used. The temporary `HttpOnly` session cookie has a 10-minute TTL and is cleared immediately on callback.
- If Google ever omits the `refresh_token`, revoke the app at `https://myaccount.google.com/permissions` and authorize again.
