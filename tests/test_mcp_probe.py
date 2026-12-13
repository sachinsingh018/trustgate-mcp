"""BoxLite egress allowlist and the read-only MCP listing probe used by the real-server study."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from sandbox import mcp_probe
from sandbox.base import SandboxSpec
from sandbox.boxlite import BoxLiteRunner
from sandbox.remote_runtime import build_bundle


def _spec(network: bool) -> SandboxSpec:
    return SandboxSpec(module="sandbox.mcp_probe", stdin_json={"url": "https://mcp.example.com/mcp"}, network=network)


@pytest.mark.parametrize(
    ("allow_net", "network", "expected"),
    [
        ((), False, {"mode": "disabled"}),
        ((), True, {"mode": "disabled"}),  # asking for network without named hosts stays closed
        (("mcp.example.com",), False, {"mode": "disabled"}),  # hosts alone do not open the box
        (("mcp.example.com",), True, {"mode": "enabled", "allow_net": ["mcp.example.com"]}),
    ],
)
def test_outbound_opens_only_for_named_hosts_and_a_network_spec(
    allow_net: tuple[str, ...], network: bool, expected: dict[str, Any]
) -> None:
    body = BoxLiteRunner(api_key="k", base_url="https://boxlite.test", allow_net=allow_net).create_body(_spec(network))
    assert body["network"] == {"outbound": expected, "inbound": {"mode": "disabled"}}


@pytest.mark.parametrize(
    "host",
    ["169.254.169.254", "10.0.0.1", "*.example.com", "example.com:8443", "localhost", "exa mple.com", ""],
)
def test_allowlist_rejects_ips_wildcards_ports_and_bare_names(host: str) -> None:
    with pytest.raises(ValueError):
        BoxLiteRunner(api_key="k", base_url="https://boxlite.test", allow_net=(host,))


def test_probe_bundle_ships_only_the_stdlib_client() -> None:
    import io
    import zipfile

    names = set(zipfile.ZipFile(io.BytesIO(build_bundle(_spec(True)))).namelist())
    assert names == {"sandbox/mcp_probe.py", "sandbox/__init__.py", ".tg_stdin.json"}


class _FakeMcp(BaseHTTPRequestHandler):
    """Streamable HTTP server: SSE for initialize, JSON for tools/list, one cursor page."""

    methods: list[str] = []

    def log_message(self, *args: Any) -> None:
        return None

    def do_POST(self) -> None:  # noqa: N802
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).methods.append(message["method"])
        if message["method"] == "initialize":
            reply = {"jsonrpc": "2.0", "id": message["id"], "result": {"protocolVersion": "2025-06-18", "serverInfo": {"name": "fake", "version": "1"}}}
            body = f"event: message\ndata: {json.dumps(reply)}\n\n".encode()
            self._send(200, body, "text/event-stream", {"Mcp-Session-Id": "s-1"})
        elif message["method"] == "notifications/initialized":
            self._send(202, b"", "application/json")
        elif message["method"] == "tools/list":
            assert self.headers["Mcp-Session-Id"] == "s-1"
            first = not message.get("params", {}).get("cursor")
            tool = {"name": "a" if first else "b", "description": "x" * 400, "inputSchema": {"properties": {"q": {}}}}
            result: dict[str, Any] = {"tools": [tool]}
            if first:
                result["nextCursor"] = "page-2"
            self._send(200, json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}).encode(), "application/json")
        else:
            self._send(400, b"{}", "application/json")

    def _send(self, code: int, body: bytes, content_type: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)


def test_probe_reads_full_descriptions_across_pages_and_never_calls_a_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeMcp)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _FakeMcp.methods = []
    # The client refuses plain http, so route its https requests to the local test server.
    url = f"http://127.0.0.1:{server.server_address[1]}/mcp"
    try:
        original = mcp_probe._post
        monkeypatch.setattr(mcp_probe, "_post", lambda _u, payload, session: original(url, payload, session))
        out = mcp_probe.probe("https://mcp.example.com/mcp")
    finally:
        server.shutdown()
    assert out["status"] == "listed"
    assert out["server_info"] == {"name": "fake", "version": "1"}
    assert [(t["name"], len(t["description"]), t["input_keys"]) for t in out["tools"]] == [("a", 400, ["q"]), ("b", 400, ["q"])]
    assert "tools/call" not in _FakeMcp.methods
    assert _FakeMcp.methods == ["initialize", "notifications/initialized", "tools/list", "tools/list"]


@pytest.mark.parametrize(
    ("code", "location", "expected"),
    [
        (307, "/mcp/", "https://mcp.example.com/mcp/"),
        (308, "https://mcp.example.com/v2/mcp", "https://mcp.example.com/v2/mcp"),
        (307, "https://other.example.net/mcp", None),  # another host would be outside the allowlist anyway
        (307, "http://mcp.example.com/mcp", None),  # never downgrade to plain http
        (302, "/mcp/", None),  # 301/302/303 may turn POST into GET, so they are not followed
    ],
)
def test_only_same_host_https_post_preserving_redirects_are_followed(code: int, location: str, expected: str | None) -> None:
    import email.message
    import urllib.error

    headers = email.message.Message()
    headers["Location"] = location
    error = urllib.error.HTTPError("https://mcp.example.com/mcp", code, "redirect", headers, None)
    assert mcp_probe._same_host_redirect("https://mcp.example.com/mcp", error) == expected


def test_probe_refuses_non_https_and_reports_instead_of_raising() -> None:
    assert mcp_probe.probe("http://169.254.169.254/mcp")["status"] == "bad_url"
    assert mcp_probe.probe("")["status"] == "bad_url"
