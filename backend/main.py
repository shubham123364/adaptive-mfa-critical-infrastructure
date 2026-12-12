
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from backend.routes.auth import router as auth_router
from backend.routes.mfa import router as mfa_router
from backend.routes.push import router as push_router
from backend.routes.webauthn import router as webauthn_router
from backend.routes.sessions import router as sessions_router
from backend.routes.factors import router as factors_router
from backend.routes.devices import router as devices_router
from backend.routes.monitoring import router as monitoring_router
from fastapi.staticfiles import StaticFiles
from backend.auth.correlation import CorrelationIdMiddleware
from backend.security_headers import SecurityHeadersMiddleware


# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

app = FastAPI(
    title="Adaptive Multi-Factor Authentication",
    description="Adaptive Multi-Factor Authentication for Critical Infrastructure",
    version="1.0.0"
)


# ==========================================
# VALIDATION ERRORS WITHOUT ECHOING INPUT
# ==========================================
# FastAPI's default 422 response repeats the submitted values ("input"),
# which would echo passwords, OTP codes and credentials back to the client.

@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError):
    errors = [
        {
            "loc": list(error.get("loc", [])),
            "msg": str(error.get("msg", "Invalid value")),
            "type": error.get("type", "value_error"),
        }
        for error in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": errors})


# ==========================================
# CORS CONFIGURATION
# ==========================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5500",
        "http://127.0.0.1:5500",
        "http://localhost:8000",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Correlation-ID", "X-Lab-Client-IP"],
    expose_headers=["X-Correlation-ID", "Retry-After"],
)

# Added last = outermost: every response, including errors, gets a
# correlation id and the security headers.
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(CorrelationIdMiddleware)


# ==========================================
# REGISTER API ROUTERS
# ==========================================

app.include_router(auth_router)
app.include_router(sessions_router)
app.include_router(factors_router)
app.include_router(devices_router)
app.include_router(mfa_router)
app.include_router(push_router)
app.include_router(webauthn_router)
app.include_router(monitoring_router)

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
# Scripts and styles for the Phase 6 pages (no inline code, strict CSP).
app.mount("/static", StaticFiles(directory=FRONTEND_DIR / "static"), name="static")


# ==========================================
# HOME ENDPOINT
# ==========================================

@app.get("/")
def home():
    return {
        "project": "Adaptive MFA",
        "status": "Running",
        "phase": "Phase 6 - Frontend and monitoring"
    }


# ==========================================
# HEALTH CHECK
# ==========================================

@app.get("/health")
def health():
    return {
        "status": "healthy",
        "application": "Adaptive MFA"
    }


# ==========================================
# PASSKEY DEMO FRONTEND
# ==========================================

@app.get("/passkey-demo")
def passkey_demo():

    page = (
        Path(__file__).resolve().parent.parent
        / "frontend"
        / "passkey.html"
    )

    if not page.is_file():
        raise HTTPException(
            status_code=404,
            detail="Passkey demo HTML file not found"
        )

    return FileResponse(
        page,
        media_type="text/html"
    )


# ==========================================
# LEGACY WEBAUTHN DEMO ENDPOINT
# ==========================================

@app.get("/webauthn-demo")
def webauthn_demo():

    page = (
        Path(__file__).resolve().parent.parent
        / "frontend"
        / "webauthn.html"
    )

    if not page.is_file():
        raise HTTPException(
            status_code=404,
            detail="WebAuthn demo HTML file not found"
        )

    return FileResponse(
        page,
        media_type="text/html"
    )
@app.get("/push-approval")
def push_approval_page():
    page = (
        Path(__file__).resolve().parent.parent
        / "frontend"
        / "push-approval.html"
    )
    if not page.is_file():
        raise HTTPException(status_code=404, detail="Push approval page not found")
    return FileResponse(page, media_type="text/html")


@app.get("/infrastructure-portal")
def infrastructure_portal():
    page = (
        Path(__file__).resolve().parent.parent
        / "frontend"
        / "infrastructure-portal.html"
    )

    if not page.is_file():
        raise HTTPException(
            status_code=404,
            detail="Infrastructure portal not found"
        )

    return FileResponse(page, media_type="text/html")


# ==========================================
# PHASE 6 PAGES
# ==========================================

def _page(name: str):
    page = FRONTEND_DIR / name
    if not page.is_file():
        raise HTTPException(status_code=404, detail="Page not found")
    return FileResponse(page, media_type="text/html")


@app.get("/register")
def register_page():
    return _page("register.html")


@app.get("/dashboard")
def dashboard_page():
    return _page("dashboard.html")


@app.get("/security-monitoring")
def security_monitoring_page():
    return _page("security-monitoring.html")
