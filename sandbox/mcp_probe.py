"""List one remote MCP server's tools from inside a sandbox (stdlib only).

Runs as `python3 -m sandbox.mcp_probe` in a disposable microVM whose outbound network is
allowlisted to the target host. Reads `{"url": "https://..."}` from `.tg_stdin.json`, then
speaks only the read-only handshake of the Streamable HTTP transport:

    initialize -> notifications/initialized -> tools/list (following cursors)

It never calls `tools/call`, sends no credentials, and prints exactly one JSON object.
"""

from __future__ import annotations

import json
import socket
import sys
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urljoin, urlsplit

STDIN_FILE = ".tg_stdin.json"
PROTOCOL_VERSION = "2025-06-18"
USER_AGENT = "trustgate-research-probe/0.1 (initialize and tools/list only)"
REQUEST_TIMEOUT_S = 12.0
MAX_BODY_BYTES = 4_000_000
MAX_PAGES = 5
MAX_TOOLS = 400
MAX_DESCRIPTION_CHARS = 20_000


class ProbeError(Exception):
    def __init__(self, status: str, detail: str, http_status: int | None = None) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail[:200]
        self.http_status = http_status
        self.redirect: str | None = None


def _messages(body: bytes, content_type: str) -> list[Any]:
    """JSON-RPC messages from a JSON body or a Server-Sent Events stream."""

    text = body.decode("utf-8", "replace")
    if "text/event-stream" in content_type:
        found: list[Any] = []
        for event in text.replace("\r\n", "\n").split("\n\n"):
            data = "\n".join(line[5:].lstrip() for line in event.split("\n") if line.startswith("data:"))
            if data:
                try:
                    found.append(json.loads(data))
                except json.JSONDecodeError:
                    continue
        return found
    if not text.strip():
        return []
    parsed = json.loads(text)
    return parsed if isinstance(parsed, list) else [parsed]


def _same_host_redirect(url: str, exc: urllib.error.HTTPError) -> str | None:
    """Target of a 307/308 that keeps POST semantics and stays on the same https host, else None."""

    if exc.code not in (307, 308):
        return None
    location = exc.headers.get("Location") if exc.headers else None
    if not location:
        return None
    target = urljoin(url, location)
    old, new = urlsplit(url), urlsplit(target)
    if new.scheme != "https" or new.hostname != old.hostname:
        return None
    return target


def _post(url: str, payload: dict[str, Any], session: str | None) -> tuple[int, dict[str, str], list[Any], str]:
    """POST one JSON-RPC message; returns status, headers, messages and the URL that answered."""

    try:
        return (*_post_once(url, payload, session), url)
    except ProbeError as exc:
        if exc.redirect is None:
            raise
        return (*_post_once(exc.redirect, payload, session), exc.redirect)


def _post_once(url: str, payload: dict[str, Any], session: str | None) -> tuple[int, dict[str, str], list[Any]]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": USER_AGENT,
        "MCP-Protocol-Version": PROTOCOL_VERSION,
    }
    if session:
        headers["Mcp-Session-Id"] = session
    request = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_S) as response:
            body = response.read(MAX_BODY_BYTES + 1)
            if len(body) > MAX_BODY_BYTES:
                raise ProbeError("too_large", "response exceeds the size cap", response.status)
            response_headers = {k.lower(): v for k, v in response.headers.items()}
            return response.status, response_headers, _messages(body, response_headers.get("content-type", ""))
    except urllib.error.HTTPError as exc:
        status = "auth" if exc.code in (401, 403) else "http_error"
        error = ProbeError(status, f"http {exc.code}", exc.code)
        error.redirect = _same_host_redirect(url, exc)
        raise error from None
    except (socket.timeout, TimeoutError):
        raise ProbeError("timeout", "request timed out") from None
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, (socket.timeout, TimeoutError)):
            raise ProbeError("timeout", "request timed out") from None
        raise ProbeError("network", type(reason).__name__ if not isinstance(reason, str) else reason) from None
    except json.JSONDecodeError:
        raise ProbeError("protocol_error", "response is not JSON-RPC") from None


def _reply(messages: list[Any], request_id: int) -> dict[str, Any]:
    for message in messages:
        if isinstance(message, dict) and message.get("id") == request_id:
            if "error" in message:
                error = message["error"] if isinstance(message["error"], dict) else {}
                raise ProbeError("rpc_error", f"json-rpc error {error.get('code')}")
            result = message.get("result")
            if isinstance(result, dict):
                return result
    raise ProbeError("protocol_error", f"no reply for request {request_id}")


def _tool(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict) or not isinstance(raw.get("name"), str):
        return None
    description = raw.get("description")
    schema = raw.get("inputSchema")
    properties = schema.get("properties") if isinstance(schema, dict) else None
    return {
        "name": raw["name"][:200],
        "description": description[:MAX_DESCRIPTION_CHARS] if isinstance(description, str) else "",
        "input_keys": sorted(str(k)[:100] for k in properties)[:100] if isinstance(properties, dict) else [],
    }


def probe(url: str) -> dict[str, Any]:
    started = time.monotonic()
    out: dict[str, Any] = {"status": "listed", "http_status": None, "server_info": None, "protocol_version": None, "tools": []}
    try:
        if not url.startswith("https://"):
            raise ProbeError("bad_url", "only https endpoints are probed")
        status, headers, messages, url = _post(
            url,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "trustgate-research-probe", "version": "0.1"},
                },
            },
            None,
        )
        out["http_status"] = status
        init = _reply(messages, 1)
        info = init.get("serverInfo")
        out["server_info"] = {k: str(info.get(k))[:200] for k in ("name", "version") if k in info} if isinstance(info, dict) else None
        out["protocol_version"] = str(init.get("protocolVersion"))[:40]
        session = headers.get("mcp-session-id")
        try:
            _post(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session)
        except ProbeError:
            pass  # some servers answer the notification with an error status; the listing decides
        cursor: str | None = None
        for page in range(MAX_PAGES):
            params: dict[str, Any] = {"cursor": cursor} if cursor else {}
            _, _, messages, url = _post(url, {"jsonrpc": "2.0", "id": 2 + page, "method": "tools/list", "params": params}, session)
            listing = _reply(messages, 2 + page)
            for raw in listing.get("tools") or []:
                tool = _tool(raw)
                if tool is not None and len(out["tools"]) < MAX_TOOLS:
                    out["tools"].append(tool)
            next_cursor = listing.get("nextCursor")
            cursor = next_cursor if isinstance(next_cursor, str) and next_cursor else None
            if cursor is None:
                break
    except ProbeError as exc:
        out["status"] = exc.status
        out["error"] = exc.detail
        if exc.http_status is not None:
            out["http_status"] = exc.http_status
    except Exception as exc:  # any other failure is reported, never raised
        out["status"] = "client_error"
        out["error"] = type(exc).__name__
    out["elapsed_ms"] = int((time.monotonic() - started) * 1000)
    return out


def main() -> int:
    try:
        with open(STDIN_FILE, encoding="utf-8") as handle:
            request = json.load(handle)
        url = request["url"] if isinstance(request, dict) and isinstance(request.get("url"), str) else ""
    except (OSError, ValueError, KeyError):
        url = ""
    print(json.dumps(probe(url), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
