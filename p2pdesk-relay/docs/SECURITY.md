# Security notes

This repository is an early-stage relay prototype. It is not yet suitable for handling sensitive desktop sessions.

## What the server protects

- Admin operations require a high-entropy bearer token configured in the Render environment.
- Devices receive random, high-entropy credentials; only SHA-256 digests are stored.
- Device credentials can be rotated or revoked.
- Pairing codes expire and invalid guesses are rate-limited per client device.
- The host must approve each pairing request.
- The server forwards session payloads only as opaque binary WebSocket messages.
- Public internet connections should use `wss://` / HTTPS.

## What the server does not protect yet

- It does not implement host/client end-to-end key exchange.
- It does not encrypt application payloads itself or verify client-side authentication tags.
- It does not provide a full account recovery, administrator audit, or multi-tenant authorization system.
- It does not provide shared session state across multiple processes or instances.
- It does not offer mature abuse detection, distributed rate limiting, or bandwidth quotas.

## Before public production use

1. Implement peer-authenticated ephemeral key exchange in both desktop clients using a reviewed protocol/library.
2. Encrypt every desktop frame, audio packet, input event, clipboard item, and control payload with an AEAD; add nonce management, replay protection, rekeying, and protocol version negotiation.
3. Make the host verify the client's identity/key independently of the relay. The pairing code alone is not a cryptographic identity proof.
4. Store device records in durable managed storage or a persistent disk, and back them up.
5. Add distributed rate limits and resource/bandwidth quotas.
6. Add audit events for enrollment, token rotation/revocation, pairing approvals, and abnormal traffic without logging secrets or desktop payloads.
7. Perform dependency, protocol, and penetration reviews before trusting the service with sensitive sessions.

Do not commit `.env`, admin tokens, device tokens, API keys, private keys, or database files.
