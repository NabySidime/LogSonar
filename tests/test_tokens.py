"""
Jetons de lecture : ils doivent pouvoir CONSULTER, et rien d'autre.
"""
import time
from contextlib import asynccontextmanager

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import db, security as sec
from app import settings_store as S
from app.api import admin, auth, ingest, monitoring, tokens, users, vulns

VALID, REVOKED, EXPIRED = "lsr_valide_123", "lsr_revoque_456", "lsr_expire_789"


@asynccontextmanager
async def lifespan(_app):
    await db.init_db()
    await S.load()
    await db.execute("DELETE FROM api_tokens")
    now = time.time()
    for tok, expires, revoked in ((VALID, now + 3600, None), (REVOKED, now + 3600, now), (EXPIRED, now - 1, None)):
        await db.execute(
            "INSERT INTO api_tokens (name, token_hash, prefix, created_at, expires_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?)",
            (tok, sec.hash_api_token(tok), tok[:10], now, expires, revoked))
    yield
    await db.close_db()


@pytest.fixture(scope="module")
def client():
    app = FastAPI(lifespan=lifespan)
    for r in (auth.router, users.router, monitoring.router, vulns.router, admin.router, ingest.router, tokens.router):
        app.include_router(r)
    sec.ip_limiter.success("readtoken:testclient")
    with TestClient(app) as c:
        yield c


def h(token=VALID):
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.parametrize("path", ["/api/alerts", "/api/vulns/summary", "/api/vulns/findings", "/api/reports",
                                  "/api/security/events"])
def test_reading_is_allowed(client, path):
    assert client.get(path, headers=h()).status_code == 200


@pytest.mark.parametrize("method,path", [
    ("POST", "/api/alerts/1/status"),       # traiter une alerte
    ("POST", "/api/vulns/scan"),            # lancer un scan
    ("POST", "/api/vulns/config/accept"),   # accepter un risque de configuration
    ("POST", "/api/containers/mute"),       # mettre un conteneur en sourdine
    ("PUT", "/api/settings"),               # modifier les paramètres
    ("POST", "/api/settings/test/email"),   # envoyer une notification
    ("POST", "/api/reports/generate"),
    ("DELETE", "/api/reports/rapport_2026-01-01.html"),
    ("POST", "/api/users"),
    ("DELETE", "/api/users/1"),
    ("POST", "/api/auth/password"),
    ("POST", "/api/auth/logout"),
    ("POST", "/api/tokens"),                # un jeton ne crée pas d'autres jetons
    ("DELETE", "/api/tokens/1"),
    ("DELETE", "/api/tokens/1/purge"),      # ni supprimer un jeton
])
def test_writing_is_refused(client, method, path):
    r = client.request(method, path, headers=h(), json={})
    assert r.status_code == 403
    assert "lecture seule" in r.json()["detail"]


@pytest.mark.parametrize("path", ["/api/settings", "/api/users", "/api/tokens", "/api/auth/me", "/api/settings/ingest"])
def test_sensitive_pages_are_refused(client, path):
    assert client.get(path, headers=h()).status_code == 403


@pytest.mark.parametrize("token", [REVOKED, EXPIRED, "lsr_inconnu", "lsr_"])
def test_invalid_tokens_are_refused(client, token):
    assert client.get("/api/alerts", headers=h(token)).status_code == 401


def test_no_token_no_access(client):
    assert client.get("/api/alerts").status_code == 401


def test_read_token_cannot_feed_the_ingest_endpoint(client):
    # Le point d'entrée du middleware a son propre jeton : un jeton de lecture n'y écrit rien
    assert client.post("/api/ingest", headers=h(), json={"events": []}).status_code == 401


# ---------------------------------------------------------------------------
# Suppression définitive d'un jeton révoqué ou expiré (session administrateur)
# ---------------------------------------------------------------------------
ADMIN = {"id": 1, "username": "admin", "email": "", "role": "admin", "totp_enabled": 1,
         "token_version": 0, "created_at": 0, "last_login": 0}


@pytest.fixture()
def admin_client():
    app = FastAPI(lifespan=lifespan)
    app.include_router(tokens.router)
    app.dependency_overrides[sec.require_admin] = lambda: ADMIN
    with TestClient(app) as c:
        yield c


def _token_ids(c):
    return {x["name"]: x["id"] for x in c.get("/api/tokens").json()["items"]}


def test_expired_and_revoked_tokens_can_be_deleted(admin_client):
    ids = _token_ids(admin_client)
    for name in (EXPIRED, REVOKED):
        assert admin_client.delete(f"/api/tokens/{ids[name]}/purge").status_code == 200
    remaining = _token_ids(admin_client)
    assert EXPIRED not in remaining and REVOKED not in remaining
    assert admin_client.delete(f"/api/tokens/{ids[EXPIRED]}/purge").status_code == 404


def test_active_token_must_be_revoked_first(admin_client):
    ids = _token_ids(admin_client)
    r = admin_client.delete(f"/api/tokens/{ids[VALID]}/purge")
    assert r.status_code == 409
    assert "révoquez-le" in r.json()["detail"]
    assert VALID in _token_ids(admin_client)
    # Révoqué, il peut ensuite être supprimé
    assert admin_client.delete(f"/api/tokens/{ids[VALID]}").status_code == 200
    assert admin_client.delete(f"/api/tokens/{ids[VALID]}/purge").status_code == 200


# ---------------------------------------------------------------------------
# Session expirée : le direct (WebSocket) doit recevoir 4401, pas une coupure anonyme
# ---------------------------------------------------------------------------
def test_websocket_without_session_is_accepted_then_closed_with_4401():
    """Fermée AVANT l'acceptation, la connexion est refusée en HTTP 403 par le serveur (uvicorn) et
    n'arrive au navigateur que comme une coupure (1006) : il retentait sans fin au lieu d'aller à la
    page de connexion. Elle doit être acceptée, puis fermée avec 4401 (code que le navigateur reçoit)."""
    from fastapi import WebSocketDisconnect
    from app.main import app as main_app
    c = TestClient(main_app)   # sans « with » : pas de démarrage complet, seulement la route /ws
    with c.websocket_connect("/ws") as ws:          # acceptée (l'ancien code levait ici)
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_text()
    assert exc.value.code == 4401
