# P2PDesk relay protocol v1

All WebSocket connections use `wss://<service>/v1/ws` on the public internet. The first frame is a UTF-8 JSON text message containing `type`, `device_id`, and `device_token` for authentication.

## Authentication

Client to server:

```json
{"type":"auth","device_id":"<uuid>","device_token":"<one-time-issued-secret>"}
```

Server to client:

```json
{"type":"auth:ok","device_id":"<uuid>","role":"host|client|both","protocol_version":1}
```

A device may have only one active WebSocket connection at a time.

## Pairing and approval

Host to server: `{"type":"host:ready"}`

Server to host: `{"type":"host:ready","pairing_code":"ABCD-EFGH","expires_in":300,"expires_at":<unix-seconds>}`

Client to server: `{"type":"session:request","pairing_code":"ABCD-EFGH"}`

Server to client: `{"type":"session:pending","request_id":"<uuid>","expires_in":60}`

Server to host: `{"type":"session:request","request_id":"<uuid>","client_label":"<label>","expires_in":60}`

Host to server (approve): `{"type":"session:approve","request_id":"<uuid>"}`

Host to server (deny): `{"type":"session:deny","request_id":"<uuid>"}`

After approval, both devices receive `session:established` with the same `session_id`. The server enforces one active session per device.

## Data channel

After `session:established`, peers send encrypted application frames as WebSocket **binary** messages. The relay forwards the exact binary message to the other session peer, without decoding, logging, or changing it. Binary messages are limited to 1 MiB by default; larger frames must be chunked by the client or the server limit explicitly changed.

Do not send plaintext video, audio, input, or control data. The server does not encrypt the frames on behalf of the client, and it does not verify their authentication tags.

## Control messages

- `{"type":"ping"}` -> `{"type":"pong","timestamp":...}`
- `{"type":"session:close"}` closes the active session.
- `error` messages include a machine-readable `code`.
- `session:closed`, `session:denied`, `session:request_expired`, `auth:revoked`, and `auth:token_rotated` are server notifications.

## Trust model

TLS protects each device-to-relay connection. It does not hide traffic from the relay. Application-level end-to-end encryption must be established between the host and client. The two clients must authenticate the peer's key (for example by comparing a fingerprint through the host-approved pairing workflow) and use a reviewed authenticated key exchange and AEAD protocol with replay protection.
