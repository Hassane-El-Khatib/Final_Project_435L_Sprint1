"""Exception hierarchy and global error handlers shared by every service."""

import logging
import uuid

from flask import current_app, request
from werkzeug.exceptions import HTTPException

from common.responses import error

logger = logging.getLogger("sidrms.errors")


class ApiError(Exception):
    """Base class for every error that should be returned to the client as JSON."""

    status_code = 400

    def __init__(self, message, errors=None, headers=None):
        super().__init__(message)
        self.message = message
        self.errors = errors
        self.headers = headers or {}


class ValidationError(ApiError):
    """Invalid, missing or malformed input (400)."""

    status_code = 400


class AuthError(ApiError):
    """Missing or invalid credentials or token (401)."""

    status_code = 401


class ForbiddenError(ApiError):
    """Authenticated but not allowed to perform the operation (403)."""

    status_code = 403


class NotFoundError(ApiError):
    """The requested record does not exist (404)."""

    status_code = 404


class ConflictError(ApiError):
    """Duplicate data or an operation blocked by related records (409)."""

    status_code = 409


class TooManyRequestsError(ApiError):
    """The client exceeded the request rate allowed for an endpoint (429)."""

    status_code = 429


class ServiceUnavailableError(ApiError):
    """A required service or the database cannot process the request right now (503)."""

    status_code = 503


HTTP_MESSAGES = {
    400: "Malformed request body",
    404: "Route not found",
    405: "Method not allowed on this endpoint",
    415: "Content-Type must be application/json",
}


def register_error_handlers(app):
    """Make every service return the same JSON error format.

    Unexpected exceptions become a generic 500 with an ``error_id``. The full traceback
    is written only to the service log under that id, so the client never sees stack
    traces, SQL, file paths or configuration values.
    """

    @app.errorhandler(ApiError)
    def handle_api_error(exc):
        response, code = error(exc.message, exc.status_code, exc.errors)
        for name, value in exc.headers.items():
            response.headers[name] = value
        if exc.status_code == 503:
            response.headers.setdefault("Retry-After", "30")
        return response, code

    @app.errorhandler(HTTPException)
    def handle_http_error(exc):
        return error(HTTP_MESSAGES.get(exc.code, exc.description), exc.code)

    @app.errorhandler(Exception)
    def handle_unexpected_error(exc):
        if isinstance(exc, OverflowError) and "SQLite INTEGER" in str(exc):
            # An id or number above SQLite's 64-bit limit (for example /assets/99999999999999999999999)
            # is a bad request, not a server failure.
            return error("A number in the request is too large", 400)
        error_id = uuid.uuid4().hex[:12]
        current_app.logger.error("Unhandled error %s on %s %s", error_id, request.method, request.path,
                                 exc_info=exc)
        from common.clients import log_event

        log_event(None, "INTERNAL_ERROR", f"Unhandled {exc.__class__.__name__} on {request.method} {request.path} "
                  f"(error_id {error_id})", "Error", current_app.name)
        return error("Internal server error. Quote the error_id when reporting this problem.", 500,
                     error_id=error_id)
