"""API error type and response envelope shared by every module."""


class E(Exception):
    """Raised anywhere to produce {success:false, error:{code,message,...}} with the given HTTP status."""
    def __init__(s, status, code, msg, headers=None, extra=None):
        s.status, s.code, s.msg, s.headers, s.extra = status, code, msg, headers or {}, extra or {}


def ok(d=None):
    return {"success": True, "data": d, "error": None}
