"""Self-tests for the business PEM root bundle and HTTPS verification.

Like the main suite these use the real Flask app, a real SQLite file and real
local TLS upstreams signed by two demo CAs (``certs/``).  Nothing about
certificate verification is mocked.
"""

from __future__ import annotations

import ssl
import threading
import time
from pathlib import Path

import pytest

from gateway.app import create_app
from gateway.config_store import ConfigStore
from gateway.trial import BUSINESS_KEY, BUSINESS_ROOTS_KEY, MANAGEMENT_KEY
from gateway.trust import business_ssl_context, parse_root_bundle

CERT_DIR = Path(__file__).resolve().parent.parent / "certs"
OLD_CA = (CERT_DIR / "old-ca.pem").read_text()
NEW_CA = (CERT_DIR / "new-ca.pem").read_text()
BOTH_CA = OLD_CA + NEW_CA


def _tls_server(cert_name: str, mode: str, delay: float = 0.0):
    """A tiny HTTPS upstream with a controllable response delay."""

    from http import server
    import json

    class Handler(server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            if delay:
                time.sleep(delay)
            payload = json.dumps({"mock": mode, "path": self.path}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        str(CERT_DIR / f"{cert_name}-server.pem"),
        str(CERT_DIR / f"{cert_name}-server.key"),
    )
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, thread


def _url(httpd) -> str:
    host, port = httpd.server_address[:2]
    # 127.0.0.1 is in both server certificates' SANs.
    return f"https://127.0.0.1:{port}"


@pytest.fixture()
def tls_upstreams():
    servers = {}

    def start(name: str, cert: str, mode: str, delay: float = 0.0):
        httpd, thread = _tls_server(cert, mode, delay)
        servers[name] = (httpd, thread, _url(httpd), mode)

    start("old", "old", "old")
    start("new", "new", "new")
    start("mismatch", "mismatch", "mismatch")
    start("slow_old", "old", "slow-old", delay=1.5)
    try:
        yield {name: info[2] for name, info in servers.items()}
    finally:
        for httpd, thread, _url_value, _mode in servers.values():
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=5)


@pytest.fixture()
def upstreams_http():
    from tests.helpers import MockServer

    server = MockServer("normal").__enter__()
    try:
        yield server.url
    finally:
        server.__exit__(None, None, None)


@pytest.fixture()
def app(tmp_path, tls_upstreams):
    application = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": str(tmp_path / "gateway.db"),
            "DEFAULT_MANAGEMENT_TARGET": "http://127.0.0.1:1",
            "DEFAULT_BUSINESS_TARGET": tls_upstreams["old"],
            "DEADLINE_MIN_SECONDS": 0.5,
            "DEADLINE_MAX_SECONDS": 60.0,
            "PROBE_TIMEOUT_SECONDS": 5.0,
            "FORWARD_TIMEOUT_SECONDS": 5.0,
            "ENFORCE_SINGLE_INSTANCE": False,
        }
    )
    yield application


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def store(app):
    return app.extensions["config_store"]


def save_business(client, target: str, roots: str | None = None):
    payload: dict = {"target": target}
    if roots is not None:
        payload["roots"] = roots
    return client.post("/api/config/business", json=payload)


def use_roots(client, roots: str):
    response = save_business(client, client.get("/api/status").get_json()["config"]["business_target"], roots)
    assert response.status_code == 200, response.get_json()


# ------------------------------------------------------------ basic trust


def test_empty_bundle_means_system_roots_only(client, tls_upstreams):
    response = client.get("/app/ping")
    assert response.status_code == 502
    body = response.get_json()
    assert body["error"] == "upstream_tls_error"
    assert "证书" in body["detail"]
    # The config default has no private roots.
    assert client.get("/api/status").get_json()["business_roots"]["count"] == 0


def test_old_ca_only_trusts_old_instance(client, tls_upstreams, store):
    assert save_business(client, tls_upstreams["old"], OLD_CA).status_code == 200
    old = client.get("/app/ping")
    assert old.status_code == 200, old.get_json()
    assert old.get_json()["mock"] == "old"

    # New instance is signed by another root: still a verification failure.
    assert save_business(client, tls_upstreams["new"]).status_code == 200
    new = client.get("/app/ping")
    assert new.status_code == 502
    assert new.get_json()["error"] == "upstream_tls_error"


def test_bundle_with_old_and_new_trusts_both(client, tls_upstreams):
    assert save_business(client, tls_upstreams["old"], BOTH_CA).status_code == 200
    old = client.get("/app/ping")
    assert old.status_code == 200 and old.get_json()["mock"] == "old"

    # Switch only the target: the saved bundle must be kept.
    response = save_business(client, tls_upstreams["new"])
    assert response.status_code == 200
    assert response.get_json()["result"]["business_roots"] == BOTH_CA
    new = client.get("/app/ping")
    assert new.status_code == 200, new.get_json()
    assert new.get_json()["mock"] == "new"


def test_hostname_mismatch_is_rejected_even_with_trusted_ca(client, tls_upstreams):
    # The certificate is issued by the old CA but names wrong.example.
    assert save_business(client, tls_upstreams["mismatch"], OLD_CA).status_code == 200
    response = client.get("/app/ping")
    assert response.status_code == 502
    body = response.get_json()
    assert body["error"] == "upstream_tls_error"
    detail = body["detail"].lower()
    assert "mismatch" in detail or "hostname" in detail or "主机名" in detail


def test_new_ca_alone_does_not_trust_old(client, tls_upstreams):
    assert save_business(client, tls_upstreams["old"], NEW_CA).status_code == 200
    response = client.get("/app/ping")
    assert response.status_code == 502
    assert response.get_json()["error"] == "upstream_tls_error"


def test_clearing_roots_returns_to_system_only(client, tls_upstreams, store):
    assert save_business(client, tls_upstreams["old"], OLD_CA).status_code == 200
    assert client.get("/app/ping").status_code == 200

    response = save_business(client, tls_upstreams["old"], "")
    assert response.status_code == 200
    assert response.get_json()["result"]["business_roots"] == ""
    assert store.get(BUSINESS_ROOTS_KEY) == ""
    assert client.get("/app/ping").status_code == 502


def test_status_exposes_bundle_summary(client, tls_upstreams):
    assert save_business(client, tls_upstreams["old"], BOTH_CA).status_code == 200
    summary = client.get("/api/status").get_json()["business_roots"]
    assert summary["count"] == 2
    subjects = [item["subject"] for item in summary["certificates"]]
    assert any("old" in subject for subject in subjects)
    assert any("new" in subject for subject in subjects)
    assert all(len(item["sha256"]) == 64 for item in summary["certificates"])


def test_bundle_normalized_and_deduplicated(client, store):
    messy = "# rotating roots\n" + (OLD_CA + NEW_CA + OLD_CA).replace("\n", "\r\n")
    response = save_business(client, "https://127.0.0.1:1", messy)
    assert response.status_code == 200, response.get_json()
    stored = store.get(BUSINESS_ROOTS_KEY)
    assert stored.count("BEGIN CERTIFICATE") == 2
    assert "\r" not in stored


# --------------------------------------------------------- invalid bundles


@pytest.mark.parametrize(
    "roots",
    [
        "not a certificate",
        OLD_CA + "\nGARBAGE\n",
        OLD_CA[: len(OLD_CA) // 2],
        (CERT_DIR / "old-server.pem").read_text(),  # leaf, not a CA
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    ],
)
def test_invalid_bundle_keeps_target_and_roots(client, store, tls_upstreams, roots):
    assert save_business(client, tls_upstreams["old"], OLD_CA).status_code == 200
    before = store.get_many([BUSINESS_KEY, BUSINESS_ROOTS_KEY])

    response = save_business(client, tls_upstreams["new"], roots)
    assert response.status_code == 400
    assert response.get_json()["code"] == "invalid_roots"
    assert store.get_many([BUSINESS_KEY, BUSINESS_ROOTS_KEY]) == before
    # The old pair is still what /app dials.
    assert client.get("/app/ping").get_json()["mock"] == "old"


def test_roots_null_is_rejected(client, store, tls_upstreams):
    before = store.get_many([BUSINESS_KEY, BUSINESS_ROOTS_KEY])
    response = client.post(
        "/api/config/business",
        json={"target": tls_upstreams["old"], "roots": None},
    )
    assert response.status_code == 400
    assert store.get_many([BUSINESS_KEY, BUSINESS_ROOTS_KEY]) == before


def test_failed_save_keeps_both_values(client, store, tls_upstreams, monkeypatch):
    assert save_business(client, tls_upstreams["old"], OLD_CA).status_code == 200
    before = store.get_many([BUSINESS_KEY, BUSINESS_ROOTS_KEY])

    def boom(*args, **kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(store, "set_many", boom)
    response = save_business(client, tls_upstreams["new"], NEW_CA)
    assert response.status_code == 500
    assert response.get_json()["code"] == "save_failed"
    monkeypatch.undo()

    assert store.get_many([BUSINESS_KEY, BUSINESS_ROOTS_KEY]) == before
    assert client.get("/app/ping").get_json()["mock"] == "old"


# ------------------------------------------------- management uses system only


def test_trial_probe_ignores_business_roots(app, client, store, tls_upstreams):
    # Save the bundle for business traffic only.
    assert save_business(client, tls_upstreams["old"], BOTH_CA).status_code == 200
    monkeypatch_trial = app.extensions["trial_manager"]

    # Start a test_trial pointing at a private-CA upstream; management probe
    # must use system roots and therefore fail verification.
    response = client.post(
        "/api/trials",
        json={"target": tls_upstreams["new"], "deadline_seconds": 30},
    )
    assert response.status_code == 201
    trial = response.get_json()["status"]["trial"]
    probe = client.get(f"/mgmt-trial/{trial['id']}/probe?path=/").get_json()
    assert probe["probe"]["ok"] is False
    assert probe["probe"]["error_kind"] == "tls_verify"
    assert probe["probe"]["counts_for_confirmation"] is False
    assert client.post(f"/api/trials/{trial['id']}/confirm").status_code == 409


def test_management_proxy_ignores_business_roots(client, store, tls_upstreams):
    assert save_business(client, tls_upstreams["old"], BOTH_CA).status_code == 200
    store.set(MANAGEMENT_KEY, tls_upstreams["old"], event="trial_confirmed")
    response = client.get("/mgmt/ping")
    assert response.status_code == 502
    assert response.get_json()["error"] == "upstream_tls_error"


# -------------------------------------------- snapshot semantics and restart


def test_business_request_keeps_pair_read_at_start(
    app, client, store, tls_upstreams
):
    """A save mid-request must not split target and roots.

    The in-flight request starts against the old instance with old-only roots,
    then the operator saves new roots (and later a new target).  The request
    must still verify with the pair it read at the start.
    """

    assert save_business(client, tls_upstreams["old"], OLD_CA).status_code == 200
    results: dict[str, object] = {}
    # A separate client for the worker thread: Flask test clients are not
    # meant to be shared across threads.
    worker_client = app.test_client()

    def slow_request():
        results["response"] = worker_client.get("/app/ping")

    # Route /app at the slow old instance so the request stays in flight.
    assert save_business(client, tls_upstreams["slow_old"], OLD_CA).status_code == 200
    thread = threading.Thread(target=slow_request)
    thread.start()
    time.sleep(0.3)
    # While it is in flight, replace target and roots with the new pair.
    saved = save_business(client, tls_upstreams["new"], NEW_CA)
    assert saved.status_code == 200
    thread.join(timeout=10)
    assert not thread.is_alive()

    response = results["response"]
    assert response.status_code == 200, response.get_json()
    assert response.get_json()["mock"] == "slow-old"

    # Requests after the save use the new pair immediately.
    after = client.get("/app/ping")
    assert after.status_code == 200
    assert after.get_json()["mock"] == "new"


def test_business_route_reads_both_keys_from_one_statement(app, store):
    snapshot_id = app.extensions["trial_manager"].business_route()
    assert snapshot_id[0] == store.get(BUSINESS_KEY)
    assert snapshot_id[1] == store.get(BUSINESS_ROOTS_KEY)


def test_get_many_is_one_snapshot(store):
    """A concurrent save must be seen either fully before or fully after."""

    store.set_many(
        {BUSINESS_KEY: "https://a", BUSINESS_ROOTS_KEY: OLD_CA},
        event="business_config_updated",
    )
    results: list[tuple[str, str]] = []
    stop = threading.Event()

    def reader():
        while not stop.is_set():
            results.append(store.get_many([BUSINESS_KEY, BUSINESS_ROOTS_KEY]))

    thread = threading.Thread(target=reader)
    thread.start()
    try:
        for index in range(40):
            target = "https://b" if index % 2 == 0 else "https://a"
            roots = BOTH_CA if index % 2 == 0 else OLD_CA
            store.set_many(
                {BUSINESS_KEY: target, BUSINESS_ROOTS_KEY: roots},
                event="business_config_updated",
            )
    finally:
        stop.set()
        thread.join(timeout=5)

    pairs = {
        (item[BUSINESS_KEY], item[BUSINESS_ROOTS_KEY]) for item in results
    }
    assert pairs <= {
        ("https://a", OLD_CA),
        ("https://b", BOTH_CA),
    }, "observed a mixed target/roots pair"


def test_legacy_endpoint_keeps_roots_and_audit(client, store, tls_upstreams):
    assert save_business(client, tls_upstreams["old"], BOTH_CA).status_code == 200
    response = client.post(
        "/api/config/business", json={"target": tls_upstreams["new"]}
    )
    assert response.status_code == 200
    assert store.get(BUSINESS_ROOTS_KEY) == BOTH_CA
    assert response.get_json()["result"]["roots_updated"] is False
    event = client.get("/api/history").get_json()["history"][0]
    assert event["event"] == "business_target_updated"
    # And the new target is served with the kept bundle.
    served = client.get("/app/ping")
    assert served.status_code == 200
    assert served.get_json()["mock"] == "new"


def test_combined_save_is_one_audit_row(client):
    assert save_business(client, "https://127.0.0.1:1", BOTH_CA).status_code == 200
    event = client.get("/api/history").get_json()["history"][0]
    assert event["event"] == "business_config_updated"
    assert "business_roots" in event["new_value"]
    assert "BEGIN CERTIFICATE" in event["new_value"]


def test_save_during_trial_still_independent(client, store, tls_upstreams):
    trial = client.post(
        "/api/trials",
        json={"target": "http://127.0.0.1:1", "deadline_seconds": 30},
    ).get_json()["status"]["trial"]
    assert save_business(client, tls_upstreams["old"], OLD_CA).status_code == 200
    client.post(f"/api/trials/{trial['id']}/cancel")
    assert store.get(BUSINESS_KEY) == tls_upstreams["old"]
    assert store.get(BUSINESS_ROOTS_KEY) == OLD_CA
    assert store.get(MANAGEMENT_KEY) == "http://127.0.0.1:1"


def test_restart_loads_last_saved_pair(tmp_path, tls_upstreams):
    database = str(tmp_path / "restart.db")
    first = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": database,
            "DEFAULT_MANAGEMENT_TARGET": "http://127.0.0.1:1",
            "DEFAULT_BUSINESS_TARGET": tls_upstreams["old"],
            "DEADLINE_MIN_SECONDS": 0.5,
            "DEADLINE_MAX_SECONDS": 60.0,
            "PROBE_TIMEOUT_SECONDS": 5.0,
            "FORWARD_TIMEOUT_SECONDS": 5.0,
            "ENFORCE_SINGLE_INSTANCE": False,
        }
    )
    client = first.test_client()
    assert save_business(client, tls_upstreams["new"], BOTH_CA).status_code == 200

    restarted = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": database,
            "DEFAULT_MANAGEMENT_TARGET": "http://127.0.0.1:1",
            # A different default must not overwrite saved values.
            "DEFAULT_BUSINESS_TARGET": "http://127.0.0.1:1",
            "ENFORCE_SINGLE_INSTANCE": False,
        }
    )
    status = restarted.test_client().get("/api/status").get_json()
    assert status["config"]["business_target"] == tls_upstreams["new"]
    assert status["config"]["business_roots"] == BOTH_CA
    response = restarted.test_client().get("/app/ping")
    assert response.status_code == 200
    assert response.get_json()["mock"] == "new"


def test_seed_does_not_overwrite_saved_roots(tmp_path):
    path = tmp_path / "seed-roots.db"
    store = ConfigStore(path)
    store.seed_defaults({BUSINESS_KEY: "https://a", BUSINESS_ROOTS_KEY: ""})
    store.set(BUSINESS_ROOTS_KEY, OLD_CA, event="business_config_updated")
    store.seed_defaults({BUSINESS_KEY: "https://a", BUSINESS_ROOTS_KEY: ""})
    assert ConfigStore(path).get(BUSINESS_ROOTS_KEY) == OLD_CA


# --------------------------------------------------------------- unit level


def test_context_cache_is_keyed_by_bundle():
    first = business_ssl_context(OLD_CA)
    second = business_ssl_context(BOTH_CA)
    assert first is not second
    assert business_ssl_context(OLD_CA) is first


def test_parse_empty_and_comment_bundles():
    assert parse_root_bundle("") == ([], "")
    # Comments-only is a mistake, not "clear my roots".
    from gateway.trust import RootsError

    with pytest.raises(RootsError):
        parse_root_bundle("  \n# nothing here\n")


def test_invalid_stored_bundle_fails_closed(client, store, tls_upstreams):
    """A hand-edited/corrupt stored bundle must not fall back to system trust."""

    assert save_business(client, tls_upstreams["old"], OLD_CA).status_code == 200
    store.set(BUSINESS_ROOTS_KEY, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", event="manual")
    response = client.get("/app/ping")
    assert response.status_code == 502
    assert response.get_json()["error"] == "invalid_stored_roots"

    probe = client.get("/api/business/probe?path=/")
    assert probe.status_code == 502
    assert probe.get_json()["error"] == "invalid_stored_roots"


def test_bundle_does_not_break_plain_http_upstreams(client, store, upstreams_http):
    """Non-TLS targets still work while a bundle is configured."""

    assert save_business(client, upstreams_http, BOTH_CA).status_code == 200
    response = client.get("/app/ping")
    assert response.status_code == 200
    assert response.get_json()["mock"] == "normal"
