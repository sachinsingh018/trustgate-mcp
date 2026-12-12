"""Control Tower static serving and CORS: `/` serves the built UI, API routes stay JSON, origins are allow-listed."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.app import create_app
from core.gateway import TrustGate
from evil_mcp.modes import ModeState

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REPO_DIST_INDEX = PROJECT_ROOT / "ui" / "dist" / "index.html"

ADMIN_TOKEN = "test-admin-token"
INDEX_HTML = (
    "<!doctype html><title>TrustGate MCP Control Tower</title><div id=\"root\"></div>"
)
ALLOWED_ORIGIN = "http://localhost:5173"


@pytest.fixture()
def gateway(tmp_path: Path) -> Iterator[TrustGate]:
    gw = TrustGate(
        data_dir=tmp_path / "data",
        offline=True,
        admin_token=ADMIN_TOKEN,
        mode_state=ModeState("clean"),
    )
    try:
        yield gw
    finally:
        gw.close()


@pytest.fixture()
def ui_dist(tmp_path: Path) -> Path:
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text(INDEX_HTML, encoding="utf-8")
    (dist / "assets" / "app.js").write_text("console.log('trustgate');", encoding="utf-8")
    return dist


def _client(app: FastAPI) -> TestClient:
    return TestClient(app)


def test_ui_dist_serves_index_assets_and_keeps_api_routes(gateway: TrustGate, ui_dist: Path) -> None:
    client = _client(create_app(gateway, ui_dist=ui_dist))

    root = client.get("/")
    assert root.status_code == 200
    assert root.headers["content-type"].startswith("text/html")
    assert "TrustGate MCP Control Tower" in root.text

    asset = client.get("/assets/app.js")
    assert asset.status_code == 200
    assert "trustgate" in asset.text

    health = client.get("/health")
    assert health.status_code == 200
    assert health.headers["content-type"].startswith("application/json")
    assert "status" in health.json()

    assert client.get("/openapi.json").status_code == 200
    assert client.get("/docs").status_code == 200

    mode = client.get("/api/v1/evil-mcp/mode")
    assert mode.status_code == 200
    assert mode.headers["content-type"].startswith("application/json")
    assert mode.json() == {"mode": "clean"}


def test_missing_ui_dist_leaves_root_not_found(gateway: TrustGate, tmp_path: Path) -> None:
    client = _client(create_app(gateway, ui_dist=tmp_path / "does-not-exist"))

    assert client.get("/").status_code == 404
    assert client.get("/health").status_code == 200


def test_cors_preflight_allows_local_dev_origin_only(gateway: TrustGate) -> None:
    client = _client(create_app(gateway, ui_dist=PROJECT_ROOT / "no-such-ui-dist"))

    allowed = client.options(
        "/api/v1/execute",
        headers={
            "Origin": ALLOWED_ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,authorization",
        },
    )
    assert allowed.status_code == 200
    assert allowed.headers.get("access-control-allow-origin") == ALLOWED_ORIGIN

    denied = client.options(
        "/api/v1/execute",
        headers={
            "Origin": "http://evil.example",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert "access-control-allow-origin" not in denied.headers


def test_repo_ui_bundle_is_served_by_default_app_factory(gateway: TrustGate) -> None:
    if not REPO_DIST_INDEX.is_file():
        pytest.skip("ui/dist/index.html not built; run `npm run build` in ui/ to enable")

    client = _client(create_app(gateway))

    root = client.get("/")
    assert root.status_code == 200
    assert "TrustGate" in root.text
