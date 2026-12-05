"""P2PDesk signalling and opaque WebSocket relay service.

The relay never decrypts binary session payloads. End-to-end encryption must be
implemented and verified by the host/client applications before production use.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any

from flask import Flask, current_app, jsonify, request
from flask_sock import Sock
from simple_websocket import ConnectionClosed


VERSION = "0.2.0"
PROTOCOL_VERSION = 1
PAIRING_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"  # excludes easily confused chars


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def token_digest(token: str) -> str:
    return sha256(token.encode("utf-8")).hexdigest()


def json_message(message_type: str, **fields: Any) -> str:
    return json.dumps({"type": message_type, **fields}, separators=(",", ":"))


@dataclass
class PeerConnection:
    device_id: str
    role: str
    label: str
    ws: Any
    send_lock: threading.Lock = field(default_factory=threading.Lock)

    def send(self, payload: str | bytes) -> bool:
        try:
            with self.send_lock:
                self.ws.send(payload)
            return True
        except Exception:
            return False

    def send_json(self, message_type: str, **fields: Any) -> bool:
        return self.send(json_message(message_type, **fields))

    def close(self) -> None:
        try:
            self.ws.close()
        except Exception:
            pass


@dataclass
class PairingCode:
    host_id: str
    expires_at: float


@dataclass
class PairRequest:
    request_id: str
    host_id: str
    client_id: str
    expires_at: float


@dataclass
class Session:
    session_id: str
    host_id: str
    client_id: str
    created_at: float
    trusted: bool = False


class RelayState:
    """SQLite-backed device credentials plus single-process live session state."""

    def __init__(self, database_path: str, pairing_ttl: int, request_ttl: int,
                 max_message_bytes: int) -> None:
        self.database_path = database_path
        self.pairing_ttl = pairing_ttl
        self.request_ttl = request_ttl
        self.max_message_bytes = max_message_bytes
        self.lock = threading.RLock()
        self.connections: dict[str, PeerConnection] = {}
        self.pairing_codes: dict[str, PairingCode] = {}
        self.requests: dict[str, PairRequest] = {}
        self.sessions: dict[str, Session] = {}
        self.device_sessions: dict[str, str] = {}
        self.trust_confirmations: dict[str, set[str]] = {}
        self.bad_code_attempts: dict[str, deque[float]] = defaultdict(deque)
        self._init_db()

    def _connect_db(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database_path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    @contextmanager
    def _database(self):
        db = self._connect_db()
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _init_db(self) -> None:
        path = Path(self.database_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._database() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS devices (
                    device_id TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('host', 'client', 'both')),
                    token_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    revoked_at TEXT
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS idx_devices_active ON devices(device_id, revoked_at)")
            db.execute("""
                CREATE TABLE IF NOT EXISTS trusted_pairs (
                    host_device_id TEXT NOT NULL,
                    client_device_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (host_device_id, client_device_id)
                )
            """)

    def create_device(self, label: str, role: str) -> tuple[str, str, str]:
        device_id = str(uuid.uuid4())
        device_token = secrets.token_urlsafe(40)
        created_at = utc_now_iso()
        with self._database() as db:
            db.execute(
                "INSERT INTO devices (device_id, label, role, token_hash, created_at) VALUES (?, ?, ?, ?, ?)",
                (device_id, label, role, token_digest(device_token), created_at),
            )
        return device_id, device_token, created_at

    def list_devices(self) -> list[dict[str, Any]]:
        with self._database() as db:
            rows = db.execute(
                "SELECT device_id, label, role, created_at, revoked_at FROM devices ORDER BY created_at DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    def revoke_device(self, device_id: str) -> bool:
        with self._database() as db:
            cursor = db.execute(
                "UPDATE devices SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL",
                (utc_now_iso(), device_id),
            )
            if cursor.rowcount:
                db.execute("DELETE FROM trusted_pairs WHERE host_device_id = ? OR client_device_id = ?", (device_id, device_id))
        with self.lock:
            connection = self.connections.get(device_id)
        if connection:
            connection.send_json("auth:revoked")
            connection.close()
        return cursor.rowcount > 0

    def rotate_device_token(self, device_id: str) -> str | None:
        new_token = secrets.token_urlsafe(40)
        with self._database() as db:
            cursor = db.execute(
                "UPDATE devices SET token_hash = ? WHERE device_id = ? AND revoked_at IS NULL",
                (token_digest(new_token), device_id),
            )
        if cursor.rowcount == 0:
            return None
        with self.lock:
            connection = self.connections.get(device_id)
        if connection:
            connection.send_json("auth:token_rotated")
            connection.close()
        return new_token

    def authenticate_device(self, device_id: str, token: str) -> dict[str, str] | None:
        with self._database() as db:
            row = db.execute(
                "SELECT device_id, label, role, token_hash FROM devices WHERE device_id = ? AND revoked_at IS NULL",
                (device_id,),
            ).fetchone()
        if row is None or not secrets.compare_digest(row["token_hash"], token_digest(token)):
            return None
        return {"device_id": row["device_id"], "label": row["label"], "role": row["role"]}

    def is_trusted_pair(self, host_device_id: str, client_device_id: str) -> bool:
        with self._database() as db:
            row = db.execute(
                "SELECT 1 FROM trusted_pairs WHERE host_device_id = ? AND client_device_id = ?",
                (host_device_id, client_device_id),
            ).fetchone()
        return row is not None

    def confirm_trust(self, connection: PeerConnection) -> tuple[bool, list[PeerConnection], str | None]:
        with self.lock:
            session_id = self.device_sessions.get(connection.device_id)
            session = self.sessions.get(session_id) if session_id else None
            if session is None:
                return False, [], "no_active_session"
            if connection.device_id not in {session.host_id, session.client_id}:
                return False, [], "not_session_peer"
            confirmed = self.trust_confirmations.setdefault(session.session_id, set())
            confirmed.add(connection.device_id)
            if not {session.host_id, session.client_id}.issubset(confirmed):
                return False, [], None
            try:
                with self._database() as db:
                    db.execute(
                        "INSERT OR IGNORE INTO trusted_pairs (host_device_id, client_device_id, created_at) VALUES (?, ?, ?)",
                        (session.host_id, session.client_id, utc_now_iso()),
                    )
            except sqlite3.Error:
                self.trust_confirmations.pop(session.session_id, None)
                return False, [], "trust_storage_failed"
            peers = [self.connections[d] for d in (session.host_id, session.client_id) if d in self.connections]
            self.trust_confirmations.pop(session.session_id, None)
            return True, peers, None

    def request_trusted_session(self, client: PeerConnection, host_device_id: str) -> tuple[Session | None, PeerConnection | None, str | None]:
        if not isinstance(host_device_id, str) or not host_device_id or len(host_device_id) > 80:
            return None, None, "invalid_peer_device_id"
        if client.role not in {"client", "both"}:
            return None, None, "role_not_permitted"
        with self._database() as db:
            row = db.execute(
                """SELECT 1 FROM trusted_pairs p
                   JOIN devices h ON h.device_id = p.host_device_id
                   JOIN devices c ON c.device_id = p.client_device_id
                   WHERE p.host_device_id = ? AND p.client_device_id = ?
                     AND h.revoked_at IS NULL AND c.revoked_at IS NULL""",
                (host_device_id, client.device_id),
            ).fetchone()
        if row is None:
            return None, None, "device_pair_not_trusted"
        with self.lock:
            host = self.connections.get(host_device_id)
            if host is None:
                return None, None, "host_offline"
            if host.role not in {"host", "both"}:
                return None, None, "peer_role_not_permitted"
            if client.device_id in self.device_sessions or host.device_id in self.device_sessions:
                return None, None, "device_busy"
            session = Session(str(uuid.uuid4()), host.device_id, client.device_id, time.time(), trusted=True)
            self.sessions[session.session_id] = session
            self.device_sessions[host.device_id] = session.session_id
            self.device_sessions[client.device_id] = session.session_id
            return session, host, None

    def add_connection(self, connection: PeerConnection) -> bool:
        with self.lock:
            current = self.connections.get(connection.device_id)
            if current is not None:
                return False
            self.connections[connection.device_id] = connection
            return True

    def _new_pairing_code(self) -> str:
        # 8 symbols (~40 bits). The code is short-lived and attempt-limited.
        raw = "".join(secrets.choice(PAIRING_ALPHABET) for _ in range(8))
        return f"{raw[:4]}-{raw[4:]}"

    def host_ready(self, host: PeerConnection) -> tuple[str, float]:
        now = time.time()
        with self.lock:
            self._purge_expired_locked(now)
            for code, record in list(self.pairing_codes.items()):
                if record.host_id == host.device_id:
                    del self.pairing_codes[code]
            for _ in range(10):
                code = self._new_pairing_code()
                if code not in self.pairing_codes:
                    break
            else:
                raise RuntimeError("Could not allocate a pairing code")
            expires_at = now + self.pairing_ttl
            self.pairing_codes[code] = PairingCode(host.device_id, expires_at)
        return code, expires_at

    def request_session(self, client: PeerConnection, code: str) -> tuple[PairRequest | None, str | None]:
        now = time.time()
        normalized = code.strip().upper()
        with self.lock:
            self._purge_expired_locked(now)
            attempts = self.bad_code_attempts[client.device_id]
            while attempts and now - attempts[0] > 60:
                attempts.popleft()
            if len(attempts) >= 8:
                return None, "rate_limited"
            record = self.pairing_codes.get(normalized)
            if record is None:
                attempts.append(now)
                return None, "invalid_or_expired_code"
            host = self.connections.get(record.host_id)
            if host is None:
                return None, "host_offline"
            if client.device_id in self.device_sessions or record.host_id in self.device_sessions:
                return None, "device_busy"
            if any(r.client_id == client.device_id for r in self.requests.values()):
                return None, "request_already_pending"
            request_id = str(uuid.uuid4())
            pairing_request = PairRequest(request_id, record.host_id, client.device_id, now + self.request_ttl)
            self.requests[request_id] = pairing_request
            client_label = client.label
        delivered = host.send_json(
            "session:request",
            request_id=request_id,
            client_label=client_label,
            expires_in=self.request_ttl,
        )
        if not delivered:
            with self.lock:
                self.requests.pop(request_id, None)
            return None, "host_offline"
        return pairing_request, None

    def approve_request(self, host: PeerConnection, request_id: str) -> tuple[Session | None, str | None, PeerConnection | None]:
        now = time.time()
        with self.lock:
            self._purge_expired_locked(now)
            pair_request = self.requests.get(request_id)
            if pair_request is None:
                return None, "request_not_found_or_expired", None
            if pair_request.host_id != host.device_id:
                return None, "not_request_owner", None
            client = self.connections.get(pair_request.client_id)
            if client is None:
                del self.requests[request_id]
                return None, "client_offline", None
            if host.device_id in self.device_sessions or client.device_id in self.device_sessions:
                return None, "device_busy", None
            session = Session(str(uuid.uuid4()), host.device_id, client.device_id, now)
            self.sessions[session.session_id] = session
            self.device_sessions[host.device_id] = session.session_id
            self.device_sessions[client.device_id] = session.session_id
            del self.requests[request_id]
        return session, None, client

    def deny_request(self, host: PeerConnection, request_id: str) -> tuple[bool, PeerConnection | None, str | None]:
        with self.lock:
            pair_request = self.requests.get(request_id)
            if pair_request is None:
                return False, None, "request_not_found_or_expired"
            if pair_request.host_id != host.device_id:
                return False, None, "not_request_owner"
            del self.requests[request_id]
            client = self.connections.get(pair_request.client_id)
        return True, client, None

    def session_peer(self, device_id: str) -> tuple[Session | None, PeerConnection | None]:
        with self.lock:
            session_id = self.device_sessions.get(device_id)
            if not session_id:
                return None, None
            session = self.sessions.get(session_id)
            if not session:
                return None, None
            peer_id = session.client_id if device_id == session.host_id else session.host_id
            return session, self.connections.get(peer_id)

    def close_session(self, session_id: str, reason: str) -> list[PeerConnection]:
        with self.lock:
            session = self.sessions.pop(session_id, None)
            if session is None:
                return []
            self.device_sessions.pop(session.host_id, None)
            self.device_sessions.pop(session.client_id, None)
            peers = [self.connections[d] for d in (session.host_id, session.client_id) if d in self.connections]
            self.trust_confirmations.pop(session.session_id, None)
        for peer in peers:
            peer.send_json("session:closed", session_id=session_id, reason=reason)
        return peers

    def disconnect(self, connection: PeerConnection) -> None:
        sessions_to_close: list[str] = []
        with self.lock:
            current = self.connections.get(connection.device_id)
            if current is connection:
                del self.connections[connection.device_id]
            self.bad_code_attempts.pop(connection.device_id, None)
            for code, record in list(self.pairing_codes.items()):
                if record.host_id == connection.device_id:
                    del self.pairing_codes[code]
            for request_id, pair_request in list(self.requests.items()):
                if pair_request.host_id == connection.device_id or pair_request.client_id == connection.device_id:
                    del self.requests[request_id]
            session_id = self.device_sessions.get(connection.device_id)
            if session_id:
                sessions_to_close.append(session_id)
        for session_id in sessions_to_close:
            self.close_session(session_id, "peer_disconnected")

    def _purge_expired_locked(self, now: float) -> None:
        for code, record in list(self.pairing_codes.items()):
            if record.expires_at <= now:
                del self.pairing_codes[code]
        expired_requests = [rid for rid, item in self.requests.items() if item.expires_at <= now]
        for request_id in expired_requests:
            item = self.requests.pop(request_id)
            client = self.connections.get(item.client_id)
            if client:
                client.send_json("session:request_expired", request_id=request_id)


def admin_authorized() -> bool:
    expected = current_app.config.get("P2PDESK_ADMIN_TOKEN", "")
    if not expected:
        return False
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return False
    supplied = header[7:].strip()
    return bool(supplied) and secrets.compare_digest(expected, supplied)


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        P2PDESK_ADMIN_TOKEN=os.getenv("P2PDESK_ADMIN_TOKEN", ""),
        P2PDESK_DATABASE_PATH=os.getenv("P2PDESK_DATABASE_PATH", "instance/p2pdesk.sqlite3"),
        P2PDESK_PAIRING_TTL_SECONDS=int(os.getenv("P2PDESK_PAIRING_TTL_SECONDS", "300")),
        P2PDESK_REQUEST_TTL_SECONDS=int(os.getenv("P2PDESK_REQUEST_TTL_SECONDS", "60")),
        P2PDESK_MAX_MESSAGE_BYTES=int(os.getenv("P2PDESK_MAX_MESSAGE_BYTES", str(1024 * 1024))),
        MAX_CONTENT_LENGTH=32 * 1024,
        SOCK_SERVER_OPTIONS={"ping_interval": 25, "max_message_size": int(os.getenv("P2PDESK_MAX_MESSAGE_BYTES", str(1024 * 1024)))},
    )
    if test_config:
        app.config.update(test_config)
        # Keep the WebSocket parser limit aligned with the app-level limit.
        app.config["SOCK_SERVER_OPTIONS"] = {
            "ping_interval": 25,
            "max_message_size": int(app.config["P2PDESK_MAX_MESSAGE_BYTES"]),
        }

    state = RelayState(
        database_path=app.config["P2PDESK_DATABASE_PATH"],
        pairing_ttl=app.config["P2PDESK_PAIRING_TTL_SECONDS"],
        request_ttl=app.config["P2PDESK_REQUEST_TTL_SECONDS"],
        max_message_bytes=app.config["P2PDESK_MAX_MESSAGE_BYTES"],
    )
    app.extensions["p2pdesk_relay_state"] = state
    sock = Sock(app)

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    @app.get("/")
    def root():
        return jsonify({"service": "P2PDesk Relay", "version": VERSION, "health": "/healthz", "api": "/v1/info"})

    @app.get("/healthz")
    def healthz():
        try:
            with state._database() as db:
                db.execute("SELECT 1").fetchone()
        except sqlite3.Error:
            app.logger.exception("Health check database probe failed")
            return jsonify({"ok": False}), 503
        return jsonify({"ok": True, "service": "p2pdesk-relay", "version": VERSION})

    @app.get("/v1/info")
    def info():
        return jsonify({
            "service": "p2pdesk-relay",
            "version": VERSION,
            "protocol_version": PROTOCOL_VERSION,
            "websocket_path": "/v1/ws",
            "capabilities": ["device_credentials", "host_approved_pairing", "trusted_reconnect", "opaque_binary_relay"],
            "end_to_end_encryption": "client responsibility; not implemented by the relay",
        })

    @app.post("/v1/admin/devices")
    def create_device():
        if not app.config.get("P2PDESK_ADMIN_TOKEN"):
            return jsonify({"error": "admin_api_not_configured"}), 503
        if not admin_authorized():
            return jsonify({"error": "unauthorized"}), 401
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify({"error": "invalid_json_body"}), 400
        label = body.get("label")
        role = body.get("role")
        if not isinstance(label, str) or not label.strip() or len(label.strip()) > 80:
            return jsonify({"error": "invalid_label", "message": "label must be 1-80 characters"}), 400
        if role not in {"host", "client", "both"}:
            return jsonify({"error": "invalid_role", "allowed": ["host", "client", "both"]}), 400
        try:
            device_id, device_token, created_at = state.create_device(label.strip(), role)
        except sqlite3.Error:
            app.logger.exception("Device creation failed")
            return jsonify({"error": "database_error"}), 500
        # The plaintext token is returned once and is never stored or retrievable again.
        return jsonify({
            "device_id": device_id,
            "device_token": device_token,
            "label": label.strip(),
            "role": role,
            "created_at": created_at,
            "warning": "Save device_token securely; it cannot be retrieved later.",
        }), 201

    @app.get("/v1/admin/devices")
    def list_devices():
        if not app.config.get("P2PDESK_ADMIN_TOKEN"):
            return jsonify({"error": "admin_api_not_configured"}), 503
        if not admin_authorized():
            return jsonify({"error": "unauthorized"}), 401
        return jsonify({"devices": state.list_devices()})

    @app.delete("/v1/admin/devices/<device_id>")
    def delete_device(device_id: str):
        if not app.config.get("P2PDESK_ADMIN_TOKEN"):
            return jsonify({"error": "admin_api_not_configured"}), 503
        if not admin_authorized():
            return jsonify({"error": "unauthorized"}), 401
        if not state.revoke_device(device_id):
            return jsonify({"error": "device_not_found_or_already_revoked"}), 404
        return jsonify({"ok": True, "device_id": device_id, "revoked": True})

    @app.post("/v1/admin/devices/<device_id>/rotate")
    def rotate_device(device_id: str):
        if not app.config.get("P2PDESK_ADMIN_TOKEN"):
            return jsonify({"error": "admin_api_not_configured"}), 503
        if not admin_authorized():
            return jsonify({"error": "unauthorized"}), 401
        new_token = state.rotate_device_token(device_id)
        if not new_token:
            return jsonify({"error": "device_not_found_or_revoked"}), 404
        return jsonify({"device_id": device_id, "device_token": new_token, "warning": "Save this token securely; it cannot be retrieved later."})

    def websocket_error(ws: Any, code: str, message: str | None = None) -> None:
        fields: dict[str, Any] = {"code": code}
        if message:
            fields["message"] = message
        try:
            ws.send(json_message("error", **fields))
        except Exception:
            pass
        try:
            ws.close()
        except Exception:
            pass

    @sock.route("/v1/ws")
    def websocket(ws):
        connection: PeerConnection | None = None
        try:
            first = ws.receive(timeout=10)
            if not isinstance(first, str):
                websocket_error(ws, "authentication_required", "Send an auth JSON message within 10 seconds.")
                return
            try:
                auth_message = json.loads(first)
            except json.JSONDecodeError:
                websocket_error(ws, "invalid_auth_message")
                return
            if not isinstance(auth_message, dict) or auth_message.get("type") != "auth":
                websocket_error(ws, "authentication_required")
                return
            device_id = auth_message.get("device_id")
            device_token = auth_message.get("device_token")
            if not isinstance(device_id, str) or not isinstance(device_token, str) or len(device_token) > 200:
                websocket_error(ws, "invalid_credentials")
                return
            device = state.authenticate_device(device_id, device_token)
            if device is None:
                websocket_error(ws, "invalid_credentials")
                return
            connection = PeerConnection(device["device_id"], device["role"], device["label"], ws)
            if not state.add_connection(connection):
                websocket_error(ws, "device_already_connected", "Only one active connection per device is allowed.")
                return
            connection.send_json("auth:ok", device_id=connection.device_id, role=connection.role, protocol_version=PROTOCOL_VERSION)

            while True:
                message = ws.receive()
                if message is None:
                    break
                if isinstance(message, bytes):
                    if len(message) > state.max_message_bytes:
                        connection.send_json("error", code="message_too_large")
                        break
                    session, peer = state.session_peer(connection.device_id)
                    if session is None or peer is None:
                        connection.send_json("error", code="no_active_session")
                        continue
                    # Opaque binary payload: the relay does not parse or decrypt it.
                    if not peer.send(message):
                        connection.send_json("error", code="peer_unavailable")
                        state.close_session(session.session_id, "peer_unavailable")
                    continue

                if not isinstance(message, str):
                    continue
                try:
                    command = json.loads(message)
                except json.JSONDecodeError:
                    connection.send_json("error", code="invalid_json")
                    continue
                if not isinstance(command, dict):
                    connection.send_json("error", code="invalid_message")
                    continue

                command_type = command.get("type")
                if command_type == "ping":
                    connection.send_json("pong", timestamp=int(time.time()))
                elif command_type == "host:ready":
                    if connection.role not in {"host", "both"}:
                        connection.send_json("error", code="role_not_permitted")
                        continue
                    code, expires_at = state.host_ready(connection)
                    connection.send_json("host:ready", pairing_code=code, expires_in=state.pairing_ttl,
                                         expires_at=int(expires_at))
                elif command_type == "session:request":
                    if connection.role not in {"client", "both"}:
                        connection.send_json("error", code="role_not_permitted")
                        continue
                    code = command.get("pairing_code")
                    if not isinstance(code, str) or len(code) > 16:
                        connection.send_json("error", code="invalid_pairing_code")
                        continue
                    pair_request, error = state.request_session(connection, code)
                    if error:
                        connection.send_json("error", code=error)
                    else:
                        connection.send_json("session:pending", request_id=pair_request.request_id,
                                             expires_in=state.request_ttl)
                elif command_type == "session:approve":
                    if connection.role not in {"host", "both"}:
                        connection.send_json("error", code="role_not_permitted")
                        continue
                    request_id = command.get("request_id")
                    if not isinstance(request_id, str):
                        connection.send_json("error", code="invalid_request_id")
                        continue
                    session, error, client = state.approve_request(connection, request_id)
                    if error:
                        connection.send_json("error", code=error)
                    elif session and client:
                        connection.send_json("session:established", session_id=session.session_id,
                                             peer_role="client", peer_device_id=client.device_id,
                                             peer_label=client.label, trusted=False,
                                             protocol_version=PROTOCOL_VERSION)
                        client.send_json("session:established", session_id=session.session_id,
                                         peer_role="host", peer_device_id=connection.device_id,
                                         peer_label=connection.label, trusted=False,
                                         protocol_version=PROTOCOL_VERSION)
                elif command_type == "session:request_trusted":
                    if connection.role not in {"client", "both"}:
                        connection.send_json("error", code="role_not_permitted")
                        continue
                    host_device_id = command.get("peer_device_id")
                    if not isinstance(host_device_id, str):
                        connection.send_json("error", code="invalid_peer_device_id")
                        continue
                    session, host, error = state.request_trusted_session(connection, host_device_id)
                    if error:
                        connection.send_json("error", code=error)
                    elif session and host:
                        host.send_json("session:established", session_id=session.session_id,
                                       peer_role="client", peer_device_id=connection.device_id,
                                       peer_label=connection.label, trusted=True,
                                       protocol_version=PROTOCOL_VERSION)
                        connection.send_json("session:established", session_id=session.session_id,
                                             peer_role="host", peer_device_id=host.device_id,
                                             peer_label=host.label, trusted=True,
                                             protocol_version=PROTOCOL_VERSION)
                elif command_type == "trust:confirm":
                    stored, peers, error = state.confirm_trust(connection)
                    if error:
                        connection.send_json("error", code=error)
                    elif stored:
                        for trusted_peer in peers:
                            trusted_peer.send_json("trust:stored")
                elif command_type == "session:deny":
                    if connection.role not in {"host", "both"}:
                        connection.send_json("error", code="role_not_permitted")
                        continue
                    request_id = command.get("request_id")
                    if not isinstance(request_id, str):
                        connection.send_json("error", code="invalid_request_id")
                        continue
                    ok, client, error = state.deny_request(connection, request_id)
                    if error:
                        connection.send_json("error", code=error)
                    else:
                        connection.send_json("session:denied", request_id=request_id)
                        if client:
                            client.send_json("session:denied", request_id=request_id)
                elif command_type == "session:close":
                    session, _peer = state.session_peer(connection.device_id)
                    if session:
                        state.close_session(session.session_id, "closed_by_peer")
                else:
                    connection.send_json("error", code="unknown_command")

        except (ConnectionClosed, TimeoutError):
            pass
        except Exception:
            app.logger.exception("WebSocket handler encountered an unexpected error")
        finally:
            if connection is not None:
                state.disconnect(connection)

    @app.errorhandler(413)
    def request_too_large(_error):
        return jsonify({"error": "request_too_large"}), 413

    return app


app = create_app()


if __name__ == "__main__":
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
    # Local development only. Render should use the Gunicorn start command in README.md.
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), threaded=True)
