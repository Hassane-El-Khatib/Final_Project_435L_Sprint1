"""Standard success and error response bodies."""

from http import HTTPStatus

from flask import jsonify, request


def success(data=None, message=None, code=200, **extra):
    """Build ``{"status": "success", "message", "count", "data", ...}``."""
    body = {"status": "success"}
    if message:
        body["message"] = message
    if isinstance(data, list):
        body["count"] = len(data)
    body.update(extra)
    if data is not None:
        body["data"] = data
    return jsonify(body), code


def reason(code):
    """Return the standard reason phrase of an HTTP status code (e.g. 404 -> Not Found)."""
    try:
        return HTTPStatus(code).phrase
    except ValueError:
        return "Error"


def error(message, code, errors=None, **extra):
    """Build ``{"status": "error", "code", "error", "message", "path", "errors"?, ...}``.

    Every service returns this exact shape for every failure, so a client can rely on
    ``code`` and ``error`` without parsing the message.
    """
    body = {"status": "error", "code": code, "error": reason(code), "message": message, "path": request.path}
    if errors:
        body["errors"] = errors
    body.update(extra)
    return jsonify(body), code
