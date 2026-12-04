from __future__ import annotations

import json

from app import PeerConnection, create_app


class FakeWebSocket:
    def __init__(self):
        self.sent = []
        self.closed = False

    def send(self, payload):
        self.sent.append(payload)

    def close(self):
        self.closed = True


def make_app(tmp_path):
    return create_app({
        "TESTING": True,
        "P2PDESK_ADMIN_TOKEN": "test-admin-token",
        "P2PDESK_DATABASE_PATH": str(tmp_path / "relay.sqlite3"),
        "P2PDESK_PAIRING_TTL_SECONDS": 300,
        "P2PDESK_REQUEST_TTL_SECONDS": 60,
        "P2PDESK_MAX_MESSAGE_BYTES": 1024 * 1024,
    })


def admin_headers():
    return {"Authorization": "Bearer test-admin-token"}


def test_health_and_info(tmp_path):
    client = make_app(tmp_path).test_client()
    assert client.get("/healthz").status_code == 200
    payload = client.get("/v1/info").get_json()
    assert payload["protocol_version"] == 1
    assert "opaque_binary_relay" in payload["capabilities"]
    assert "client responsibility" in payload["end_to_end_encryption"]


def test_admin_device_lifecycle(tmp_path):
    client = make_app(tmp_path).test_client()

    denied = client.post("/v1/admin/devices", json={"label": "Host", "role": "host"})
    assert denied.status_code == 401

    created = client.post(
        "/v1/admin/devices",
        headers=admin_headers(),
        json={"label": "Office PC", "role": "host"},
    )
    assert created.status_code == 201
    device = created.get_json()
    assert device["device_id"]
    assert len(device["device_token"]) > 30

    listed = client.get("/v1/admin/devices", headers=admin_headers()).get_json()["devices"]
    assert len(listed) == 1
    assert listed[0]["label"] == "Office PC"
    assert "token" not in listed[0]

    rotated = client.post(
        f"/v1/admin/devices/{device['device_id']}/rotate",
        headers=admin_headers(),
    )
    assert rotated.status_code == 200
    assert rotated.get_json()["device_token"] != device["device_token"]

    revoked = client.delete(
        f"/v1/admin/devices/{device['device_id']}",
        headers=admin_headers(),
    )
    assert revoked.status_code == 200
    assert client.delete(
        f"/v1/admin/devices/{device['device_id']}",
        headers=admin_headers(),
    ).status_code == 404


def test_host_approved_pairing_state_machine(tmp_path):
    app = make_app(tmp_path)
    http = app.test_client()
    state = app.extensions["p2pdesk_relay_state"]

    host_created = http.post(
        "/v1/admin/devices", headers=admin_headers(),
        json={"label": "Windows Host", "role": "host"},
    ).get_json()
    client_created = http.post(
        "/v1/admin/devices", headers=admin_headers(),
        json={"label": "Mac Client", "role": "client"},
    ).get_json()

    host_device = state.authenticate_device(host_created["device_id"], host_created["device_token"])
    client_device = state.authenticate_device(client_created["device_id"], client_created["device_token"])
    assert host_device and client_device

    host_ws = FakeWebSocket()
    client_ws = FakeWebSocket()
    host_conn = PeerConnection(host_device["device_id"], host_device["role"], host_device["label"], host_ws)
    client_conn = PeerConnection(client_device["device_id"], client_device["role"], client_device["label"], client_ws)
    assert state.add_connection(host_conn)
    assert state.add_connection(client_conn)

    code, _expires = state.host_ready(host_conn)
    pair_request, error = state.request_session(client_conn, code)
    assert error is None
    assert pair_request is not None

    session, error, paired_client = state.approve_request(host_conn, pair_request.request_id)
    assert error is None
    assert session is not None
    assert paired_client is client_conn

    # Binary payloads remain opaque. The state layer never decrypts or inspects them.
    session_for_host, peer_for_host = state.session_peer(host_conn.device_id)
    assert session_for_host == session
    assert peer_for_host is client_conn
    marker = b"\x00opaque-encrypted-frame\xff"
    assert peer_for_host.send(marker)
    assert client_ws.sent[-1] == marker

    state.close_session(session.session_id, "test_complete")
    assert state.session_peer(host_conn.device_id) == (None, None)


def test_invalid_role_rejected(tmp_path):
    client = make_app(tmp_path).test_client()
    response = client.post(
        "/v1/admin/devices", headers=admin_headers(),
        json={"label": "Bad role", "role": "admin"},
    )
    assert response.status_code == 400
