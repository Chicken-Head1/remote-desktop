# P2PDesk Relay Service

A standalone Python/Flask service for P2PDesk device enrollment, host-approved session signalling, and WebSocket forwarding of opaque binary payloads.

**Status: early prototype (relay v0.2.0; protocol v1 with optional trusted-reconnect capability).** This is a server foundation for client integration and controlled testing, not a finished remote-desktop product or a production-hardened public relay.

## What it does

- `GET /healthz` — Render health check.
- `GET /v1/info` — service and protocol capabilities.
- Admin API to create, list, rotate and revoke device credentials.
- Authenticated WebSocket connections over `wss://`.
- Host creates a short-lived pairing code.
- Client submits the code and asks to connect.
- Host explicitly approves or denies the request.
- Once approved, the server forwards binary WebSocket messages between the two devices without parsing or decrypting them.
- After both endpoints verify and confirm the other's persistent identity key, the relay stores the host/client device pair and supports later pairing-code-free reconnects.

The host and client both make outbound WebSocket connections to the Render service. This means the relay path does not require an inbound firewall rule on either device. It is a logical host/client session through the relay, not a direct TCP connection to the client's private IP address.

## Important security boundary

**This server does not implement end-to-end encryption.** It forwards binary messages as opaque bytes, but privacy depends on the P2PDesk host and client encrypting and authenticating every binary payload before it is sent. Until that client-side cryptography is implemented and independently tested, do not send sensitive desktop content through this service.

Recommended client design:

- Authenticate the device to this service using its device ID and device token over TLS.
- After host approval, the two clients perform an authenticated ephemeral key exchange directly with each other, carried inside the relay's binary channel.
- Verify peer identity using a trusted pairing/fingerprint mechanism; do not trust the relay to choose or certify the peer key.
- Derive fresh per-session keys and use an established AEAD construction (for example, ChaCha20-Poly1305 or AES-GCM) with unique nonces and replay protection.
- Encrypt video, audio, input, control messages, and any metadata that should remain private. Avoid sending sensitive session details in the JSON signalling messages.
- Keep the server's device token separate from the end-to-end encryption keys.

The relay necessarily sees connection metadata such as device IDs, IP addresses, connection times, pairing codes, and traffic volume. It also knows which two device connections are participating in a session. It does not need to see desktop frames or input events.

## Deploy to Render

Create a **new public GitHub repository** for these files, separate from your existing website repository. Do not put secrets in the repository.

There are two deployment methods:

**Recommended: use the included Blueprint.** In the Render Dashboard, choose **New → Blueprint**, connect this repository, and let Render read `render.yaml`. The Blueprint sets the service name, Python runtime, Singapore region, free test plan, build/start commands, health check, and environment variables. The region is set to Singapore as a practical starting point for users in Australia; Render does not currently let you change a service's region after creation, so choose carefully. See [Render regions](https://render.com/docs/regions).

**Alternatively: create a Web Service manually.** Connect the repository and use these settings:

| Setting | Value |
|---|---|
| Name | `p2pdesk-relay` |
| Branch | `main` (or the branch containing these files) |
| Root Directory | Leave blank if files are at repository root |
| Runtime | Python 3 |
| Region | Singapore |
| Build command | `pip install -r requirements.txt` |
| Start command | `gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 100 --timeout 0 app:app` |
| Health check path | `/healthz` |
| Auto-deploy | On Commit |

The repository includes `.python-version` set to `3.12.12`, so Render uses that version rather than its newer default. Render supports pinning Python with this file. See [Render Python version configuration](https://render.com/docs/python-version).

The one-worker setting is intentional in this prototype: live WebSocket connections, pairing codes, and sessions are kept in process memory. Multiple Gunicorn workers or multiple Render instances would have separate, inconsistent live-session state. The Flask-Sock documentation recommends Gunicorn threads for concurrent WebSocket connections; each connection occupies a thread. See [Flask-Sock deployment guidance](https://flask-sock.readthedocs.io/en/latest/web_servers.html).

Set these environment variables in Render:

| Variable | Value |
|---|---|
| `P2PDESK_ADMIN_TOKEN` | A long random secret generated by Render or generated locally with `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `P2PDESK_DATABASE_PATH` | `instance/p2pdesk.sqlite3` for an initial trial |
| `P2PDESK_PAIRING_TTL_SECONDS` | `300` |
| `P2PDESK_REQUEST_TTL_SECONDS` | `60` |
| `P2PDESK_MAX_MESSAGE_BYTES` | `1048576` |

Keep `P2PDESK_ADMIN_TOKEN` private. It grants the ability to create device credentials and revoke devices. Do not place it in the desktop application, a public repository, or a client-side configuration file.

### Persistence warning

Render web services have an ephemeral filesystem by default. The SQLite database in `instance/` will be lost on a redeploy or restart. That means registered device credentials will be lost too. For any continuing use, connect a managed datastore or attach a persistent disk to a supported paid web service and set `P2PDESK_DATABASE_PATH` to a path under its mount point, such as `/var/data/p2pdesk.sqlite3`. See [Render persistent disks](https://render.com/docs/disks). A disk-backed service is single-instance; this prototype already requires one process/instance for its in-memory WebSocket session state.

Do not assume a free Render service is suitable for a continuous desktop relay. Free services spin down after 15 minutes of inactivity and wake when they receive a new HTTP request or WebSocket connection; deploys and instance restarts can also interrupt active WebSockets. A relay can transfer substantial outbound bandwidth. Check current plan limits and costs before streaming real desktop video. See [Render WebSockets](https://render.com/docs/websocket) and [first deploy/free service behavior](https://render.com/docs/your-first-deploy).

### Custom domain

After the first successful deploy, add `p2p.hamptergames.cc` under the service's **Settings → Custom Domains**. Render will show the required DNS target. At your DNS provider, create a `CNAME` record for host/name `p2p` pointing to the exact `<service-name>.onrender.com` hostname Render shows. Remove any conflicting `AAAA` record for `p2p`. Return to Render and verify the domain; Render provisions and renews TLS automatically. The service will then be available at `https://p2p.hamptergames.cc` and `wss://p2p.hamptergames.cc`.

Only after the custom domain is verified and working, disable the default Render subdomain under **Settings → Custom Domains → Render Subdomain**. That makes the `onrender.com` hostname return 404 while leaving the custom domain available. See [Render custom domains](https://render.com/docs/custom-domains).

## First deployment smoke test

After deployment, replace `YOUR-SERVICE` with the hostname Render assigned:

```bash
curl https://YOUR-SERVICE.onrender.com/healthz
curl https://YOUR-SERVICE.onrender.com/v1/info
```

Expected health response:

```json
{"ok":true,"service":"p2pdesk-relay","version":"0.1.0"}
```

## Create device credentials

Run this from a trusted computer. Keep the admin token out of shell history where practical; the example below uses an environment variable.

```bash
export P2PDESK_ADMIN_TOKEN='paste-the-render-admin-token-here'
export P2PDESK_URL='https://YOUR-SERVICE.onrender.com'

curl -sS -X POST "$P2PDESK_URL/v1/admin/devices" \
  -H "Authorization: Bearer $P2PDESK_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"label":"Windows gaming PC","role":"host"}'
```

Create another device for the client by changing the label and role to `client`. The API returns a `device_id` and a one-time `device_token`. Store those credentials securely; the server stores only a SHA-256 digest of each randomly generated token and cannot show the original token again. You can rotate a token or revoke a device through the admin endpoints.

Admin endpoints:

- `POST /v1/admin/devices` — create `{ "label": "...", "role": "host|client|both" }`.
- `GET /v1/admin/devices` — list device metadata (never returns tokens).
- `POST /v1/admin/devices/<device_id>/rotate` — issue a new token and invalidate the old one.
- `DELETE /v1/admin/devices/<device_id>` — revoke a device.

All require `Authorization: Bearer <P2PDESK_ADMIN_TOKEN>`.

## WebSocket protocol v1

Connect to `wss://YOUR-SERVICE.onrender.com/v1/ws`. The first text frame must be sent within 10 seconds:

```json
{"type":"auth","device_id":"DEVICE_ID","device_token":"DEVICE_TOKEN"}
```

Server response:

```json
{"type":"auth:ok","device_id":"DEVICE_ID","role":"host","protocol_version":1}
```

### Host commands

Host creates a pairing code:

```json
{"type":"host:ready"}
```

Server response contains `pairing_code` and `expires_in` (default five minutes).

When a client requests to connect, the host receives:

```json
{"type":"session:request","request_id":"...","client_label":"Mac client","expires_in":60}
```

Approve:

```json
{"type":"session:approve","request_id":"..."}
```

Or deny:

```json
{"type":"session:deny","request_id":"..."}
```

### Client command

```json
{"type":"session:request","pairing_code":"ABCD-EFGH"}
```

### Session messages

After approval, both peers receive `session:established` with a shared `session_id`. They then exchange **binary WebSocket messages only**. The server forwards each binary message to the other peer unchanged. Put your authenticated-encryption envelope inside the binary payload; this server does not create or verify that envelope.

Either peer can end the session with:

```json
{"type":"session:close"}
```

The server supports `{"type":"ping"}` and replies with `{"type":"pong"}`. WebSocket protocol ping/pong frames are also enabled at a 25-second interval.

## Local development

```bash
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
export P2PDESK_ADMIN_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
python app.py
```

Local HTTP/WebSocket URLs are `http://127.0.0.1:5000` and `ws://127.0.0.1:5000/v1/ws`. Use `wss://` for Render/public internet connections.

Run tests:

```bash
pip install -r requirements-dev.txt
pytest -q
```

## Trusted reconnect (relay v0.2.0)

The relay keeps WebSocket protocol version 1 and advertises the optional `trusted_reconnect` capability in `GET /v1/info`. After a first-time session that the host approved, both endpoints must independently verify and save the peer's persistent public identity key locally. Each then sends `{"type":"trust:confirm"}`. The relay stores a trusted-pair row in SQLite only after both confirm the same live session.

For later sessions, a client sends `{"type":"session:request_trusted","peer_device_id":"HOST_DEVICE_ID"}`. The relay verifies the stored relationship, registered and non-revoked devices, online state, roles and busy state. It then establishes a session without another pairing code or host approval. The endpoints still verify signed identity handshakes against locally pinned keys before enabling media or input. Missing or changed pins fail closed.

Revoking either device also deletes trusted-pair records involving it. The trusted-pair table is created automatically at startup. Keep the SQLite file on durable storage if relationships must survive Render restarts and deploys.

## Current prototype limitations

- One running process and one Render instance only; no Redis/Postgres pub-sub or cross-instance session routing.
- SQLite device records need a persistent disk or managed database to survive Render restarts/deploys.
- No user account system, email login, billing, or web dashboard.
- Pairing is short-code based and host-approved; production deployments should add stronger abuse controls and monitoring.
- No direct UDP/STUN/TURN/NAT traversal implementation yet. This WebSocket relay works by both peers connecting outbound to the Render service.
- No end-to-end encryption implementation in this repository. The desktop clients must implement authenticated key exchange and AEAD before this can truthfully be described as end-to-end encrypted.
- WebSocket connections end when the service restarts or deploys; clients must reconnect and re-establish sessions.


## Compatibility notes

Relay release 0.2.0 is backward compatible with pairing-code clients. Trusted reconnect is an optional capability used by the matching P2PDesk 0.3.2 host and client. Keep the single Gunicorn worker and one Render instance unless session routing is moved to shared infrastructure.
