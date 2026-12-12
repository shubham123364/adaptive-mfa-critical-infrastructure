"""
Request correlation ids (Phase 5).

Every HTTP request gets a correlation id: a valid UUID from the incoming
X-Correlation-ID header, or a new one. It is returned in the X-Correlation-ID
response header and stored in a context variable for the request.

Before each database flush, any AuditLog or LoginAttempt row written without
a correlation id receives the request's id, so every audit event can be
traced back to the request that caused it. Rows that already carry one
(for example the factor step of a login, which keeps the login's id) are
left unchanged.
"""

import uuid
from contextvars import ContextVar

from sqlalchemy import event
from sqlalchemy.orm import Session

_current: ContextVar[str | None] = ContextVar("correlation_id", default=None)

HEADER = b"x-correlation-id"


def current_correlation_id() -> str | None:
    return _current.get()


def _valid(value: str | None) -> str | None:
    if not value or len(value) > 64:
        return None
    try:
        return str(uuid.UUID(value))
    except ValueError:
        return None


class CorrelationIdMiddleware:
    """Pure ASGI middleware, so the context variable reaches sync handlers."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        incoming = None
        for name, value in scope.get("headers", []):
            if name == HEADER:
                incoming = _valid(value.decode("latin-1"))
                break
        correlation_id = incoming or str(uuid.uuid4())
        token = _current.set(correlation_id)

        async def send_with_header(message):
            if message["type"] == "http.response.start":
                headers = [(k, v) for k, v in message.get("headers", []) if k.lower() != HEADER]
                headers.append((HEADER, correlation_id.encode("latin-1")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_header)
        finally:
            _current.reset(token)


@event.listens_for(Session, "before_flush")
def _fill_correlation_ids(session, flush_context, instances):
    correlation_id = _current.get()
    if not correlation_id:
        return
    from backend.models import AuditLog, LoginAttempt
    for obj in session.new:
        if isinstance(obj, (AuditLog, LoginAttempt)) and not obj.correlation_id:
            obj.correlation_id = correlation_id
