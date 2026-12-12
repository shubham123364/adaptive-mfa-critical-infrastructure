"""
HTTP security headers (Phase 5).

* All responses: nosniff, no framing, no referrer, restricted browser features.
* API responses (JSON): Cache-Control no-store, so tokens, risk details and
  audit data are not cached by the browser or a proxy.
* HTML pages served by this app: a Content-Security-Policy that allows only
  same-origin resources. The pages use inline scripts and styles, so
  'unsafe-inline' is still needed for those. The Phase 6 pages (/register,
  /dashboard, /security-monitoring) keep all code in /static and get a
  strict policy without 'unsafe-inline'. Swagger UI (/docs, /redoc) loads from a CDN and is left out.
* HSTS only when SESSION_COOKIE_SECURE is true (that is, behind HTTPS).
"""

from backend import config as cfg

CSP = (
    "default-src 'self'; script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'; form-action 'self'"
)
# Phase 6 pages load all script and style from /static, so they get a CSP
# without 'unsafe-inline'.
STRICT_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'; form-action 'self'"
)
STRICT_PAGES = ("/register", "/dashboard", "/security-monitoring")
DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")


class SecurityHeadersMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                present = {k.lower() for k, _ in headers}
                content_type = next((v for k, v in headers if k.lower() == b"content-type"), b"")

                def add(name: bytes, value: str):
                    if name not in present:
                        headers.append((name, value.encode("latin-1")))

                add(b"x-content-type-options", "nosniff")
                add(b"x-frame-options", "DENY")
                add(b"referrer-policy", "no-referrer")
                add(b"permissions-policy", "camera=(), microphone=(), geolocation=()")
                if b"application/json" in content_type:
                    add(b"cache-control", "no-store")
                if b"text/html" in content_type and not path.startswith(DOCS_PATHS):
                    add(b"content-security-policy", STRICT_CSP if path in STRICT_PAGES else CSP)
                if cfg.SESSION_COOKIE_SECURE:
                    add(b"strict-transport-security", "max-age=31536000; includeSubDomains")
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)
