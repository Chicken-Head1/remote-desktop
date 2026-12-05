# Security notes

This relay remains an early prototype and has not undergone an independent security audit.

## What the relay protects

- Admin operations require a high-entropy bearer token configured in the Render environment.
- Devices receive random credentials; only SHA-256 digests are stored.
- Device credentials can be rotated or revoked. Revoking a device also deletes its trusted-pair records.
- Pairing codes expire and invalid guesses are rate-limited per client.
- The host must approve first-time pairing.
- Mutual trust is saved only after both endpoints confirm the same live session.
- Trusted reconnect checks the stored pair, active device records, roles, online state and one-session-per-device constraint.
- Session payloads are forwarded as opaque binary messages.

## What the relay does not protect

- The relay does not generate, verify or store endpoint cryptographic identities or peer public-key pins. Clients must verify signed identity handshakes against local pins.
- A trusted-pair row authorizes routing only; it is not cryptographic proof of peer identity.
- The relay does not encrypt application payloads or verify endpoint AEAD tags.
- There is no shared live session state across multiple processes or service instances.

## Required controls

1. Clients must store persistent private identity keys locally and peer public-key pins locally with restrictive permissions.
2. Clients must sign a fresh ephemeral key exchange and bind the signature to endpoint role and current relay session ID.
3. A missing or changed local pin on a relay-trusted connection must fail closed. Never silently overwrite pins.
4. Encrypt desktop frames, input events, clipboard data and control payloads with AEAD, replay protection and rekeying.
5. Keep the relay SQLite database on durable storage if device registrations and trusted pairs must survive restarts.
6. Keep one Gunicorn worker and one service instance unless live-session routing is moved to shared infrastructure.
7. Never commit admin tokens, device tokens, private identity keys or database files.
