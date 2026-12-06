"""
Recherches faites dans LogSonar (ex. « /.hg/hgrc » dans la page Menaces) : le log du proxy
placé devant LogSonar les montre, elles ne doivent pas devenir des attaques. Une vraie
attaque, elle, reste détectée.
"""
import time

from app.detection.engine import OwnRequests, analyze, own_requests

from test_tokens import client, h  # noqa: F401  (fixture du client authentifié par jeton)

IP = "197.149.244.229"
SEARCH = "/api/security/events?q=%20%2F.hg%2Fhgrc&since=1796515200&limit=50&offset=0"


def nginx(path, status=200, ip=IP, size=465):
    return (f'{ip} - - [06/Dec/2026:21:54:40 +0000] "GET {path} HTTP/1.1" {status} {size} '
            f'"https://logsonar.example/" "Mozilla/5.0"')


def test_search_without_record_is_flagged():
    # Comportement d'avant : la recherche ressemblait à un fichier sensible servi
    assert analyze(nginx(SEARCH + "&x=1"), "proxy")["attack_type"] == "Fichier sensible exposé"


def test_search_served_to_logged_in_user_is_not_an_attack():
    own_requests.record(IP, "GET", SEARCH)
    ev = analyze(nginx(SEARCH), "proxy")
    assert ev["attack_type"] is None
    assert ev["kind"] == "web" and ev["ip"] == IP  # toujours compté dans le trafic


def test_same_request_from_another_ip_is_still_an_attack():
    own_requests.record(IP, "GET", SEARCH)
    assert analyze(nginx(SEARCH, ip="45.155.205.7"), "proxy")["attack_type"] == "Fichier sensible exposé"


def test_refused_request_is_still_analyzed():
    own_requests.record(IP, "GET", "/.hg/hgrc")
    assert analyze(nginx("/.hg/hgrc", status=404, size=153), "proxy")["attack_type"] == "Recherche de fichiers sensibles"


def test_record_expires_and_memory_is_bounded():
    r = OwnRequests()
    r.record(IP, "GET", "/a", now=1000)
    assert r.matches(IP, "GET", "/a", now=1000 + r.TTL - 1)
    assert not r.matches(IP, "GET", "/a", now=1000 + r.TTL + 1)
    r.MAX = 3
    for i in range(10):
        r.record(IP, "GET", f"/p{i}", now=2000)
    assert len(r._seen) <= 3 and r.matches(IP, "GET", "/p9", now=2000)


def test_authenticated_api_request_is_recorded_raw(client):  # noqa: F811
    path = "/api/security/events?q=%20%2F.svn%2Fentries&limit=5"
    assert client.get(path, headers=h()).status_code == 200
    assert own_requests.matches("testclient", "GET", path, now=time.time())


def test_unauthenticated_request_is_not_recorded(client):  # noqa: F811
    path = "/api/security/events?q=%2F.git%2Fconfig&limit=7"
    assert client.get(path).status_code == 401
    assert not own_requests.matches("testclient", "GET", path)
