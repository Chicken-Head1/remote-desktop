# P2PDesk relay protocol v1 with trusted reconnect

All WebSocket connections use `wss://<service>/v1/ws`. The first frame is a UTF-8 JSON message containing `type`, `device_id` and `device_token`.

## Authentication

Client sends:

```json
{"type":"auth","device_id":"<uuid>","device_token":"<secret>"}
```

Server replies with `auth:ok` and `protocol_version:1`. A device may have only one active WebSocket connection.

## First-time pairing

Host sends `{"type":"host:ready"}` and receives a short-lived pairing code.

Client sends:

```json
{"type":"session:request","pairing_code":"ABCD-EFGH"}
```

The host receives `session:request` and must send `session:approve` or `session:deny`. After approval both endpoints receive `session:established` with `session_id`, `peer_device_id`, `peer_label` and `trusted:false`.

The endpoints perform their signed identity handshake through the opaque binary channel. Each endpoint must verify and display the other endpoint's persistent public-key fingerprint. After local user confirmation, each saves the peer public key locally and sends `{"type":"trust:confirm"}` over its authenticated WebSocket.

The relay stores the host/client device-ID pair in SQLite only after both endpoints confirm the same live session. It then sends `{"type":"trust:stored"}` to both. The relay does not store public or private keys.

## Later trusted reconnect

The client sends:

```json
{"type":"session:request_trusted","peer_device_id":"<host-device-uuid>"}
```

The relay checks that the host/client device pair exists, both device records remain active, both devices are online and role-authorized, and neither is busy. It creates a session without a pairing code or host approval and sends `session:established` with peer metadata and `trusted:true` to both.

Trusted routing does not replace cryptographic authentication. Both endpoints must verify the peer's signed identity against the locally pinned public key, bound to the current relay session ID, before enabling input or media. A missing local pin or changed key fails closed. Users must use first-time pairing again to establish a replacement trust relationship.

## Data channel and limits

After `session:established`, peers send encrypted binary messages. The relay forwards the payload unchanged. The default binary message limit is 1 MiB; clients should chunk larger messages.

The server enforces one active session per device. Either peer may send `{"type":"session:close"}`. The relay emits `session:closed` to both and releases the session. The host can send `host:ready` again on the same authenticated WebSocket and accept a later connection.

## Other controls

- `{"type":"ping"}` receives `{"type":"pong","timestamp":...}`.
- Errors include a machine-readable `code`.
- Notifications include `session:closed`, `session:denied`, `session:request_expired`, `auth:revoked` and `auth:token_rotated`.

## Security boundary

TLS protects each endpoint-to-relay connection. End-to-end encryption and peer identity verification are endpoint responsibilities. The relay sees device IDs, connection metadata and trusted device-ID relationships, but no private identity keys or public-key pins. Store the SQLite database on durable storage if registrations and trusted pairs must survive restarts.
