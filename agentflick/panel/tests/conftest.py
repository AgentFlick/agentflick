"""Shared tools for the panel tests."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from fastapi.testclient import TestClient

import agentflick.panel.main as panel

# The panel answers only allowed Host names; the tests connect with the address the browser uses.
BASE_URL = "http://127.0.0.1:8000"


@pytest.fixture
def client() -> TestClient:
    return TestClient(panel.app, base_url=BASE_URL)


class Stop(Exception):
    """Stops the app once the response header has been seen (for endpoints with endless streams)."""


def asgi_call(method: str, path: str, headers: dict[str, str | bytes] | None = None,
              chunks: list[bytes] | None = None, endless: bytes | None = None,
              head_only: bool = False, max_receives: int = 64) -> dict[str, Any]:
    """Calls the app directly through the ASGI interface, without an HTTP server.

    It measures two things TestClient cannot show: how many times the app asks for the request body
    (`receives`) and the first response line of an endpoint with an endless stream (e.g. /events). If `endless` is given
    the body is served as never-ending chunks; if `max_receives` is exceeded the test fails (unbounded read).
    """
    raw = {"host": "127.0.0.1:8000"} | (headers or {})
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
        "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
        "headers": [(k.lower().encode(), v if isinstance(v, bytes) else v.encode()) for k, v in raw.items()],
        "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 8000),
    }
    out: dict[str, Any] = {"receives": 0, "status": None, "headers": {}, "body": b""}
    pending = list(chunks or [b""])

    async def receive() -> dict[str, Any]:
        if endless is None and not pending:
            await asyncio.Event().wait()  # the body is over; the connection waits open as on a real server
        out["receives"] += 1
        if out["receives"] > max_receives:
            raise AssertionError("the app reads the body without a limit")
        if endless is not None:
            return {"type": "http.request", "body": endless, "more_body": True}
        return {"type": "http.request", "body": pending.pop(0), "more_body": bool(pending)}

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.start":
            out["status"] = message["status"]
            out["headers"] = {k.decode().lower(): v.decode("latin-1") for k, v in message["headers"]}
            if head_only:
                raise Stop
        elif message["type"] == "http.response.body":
            out["body"] += message.get("body", b"")

    async def run() -> None:
        try:
            await asyncio.wait_for(panel.app(scope, receive, send), 10)
        except Exception:  # Stop may arrive inside an ExceptionGroup depending on the version
            if not (head_only and out["status"] is not None):
                raise

    asyncio.run(run())
    return out


@pytest.fixture
def asgi():
    return asgi_call
