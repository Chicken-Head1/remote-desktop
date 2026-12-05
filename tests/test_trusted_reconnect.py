import tempfile
import unittest
from pathlib import Path

from app import PeerConnection, RelayState


class FakeWebSocket:
    def __init__(self):
        self.messages = []
        self.closed = False

    def send(self, payload):
        self.messages.append(payload)

    def close(self):
        self.closed = True


class TrustedReconnectStateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp.name) / "relay.sqlite3")
        self.state = RelayState(self.db_path, pairing_ttl=300, request_ttl=60,
                                max_message_bytes=1024 * 1024)
        self.host_id, _, _ = self.state.create_device("Windows", "host")
        self.client_id, _, _ = self.state.create_device("macOS", "client")
        self.host = PeerConnection(self.host_id, "host", "Windows", FakeWebSocket())
        self.client = PeerConnection(self.client_id, "client", "macOS", FakeWebSocket())
        self.assertTrue(self.state.add_connection(self.host))
        self.assertTrue(self.state.add_connection(self.client))

    def tearDown(self):
        self.temp.cleanup()

    def first_session(self):
        code, _ = self.state.host_ready(self.host)
        request, error = self.state.request_session(self.client, code)
        self.assertIsNone(error)
        session, error, client = self.state.approve_request(self.host, request.request_id)
        self.assertIsNone(error)
        self.assertIs(client, self.client)
        self.assertIsNotNone(session)
        return session

    def trust_both(self):
        self.first_session()
        stored, peers, error = self.state.confirm_trust(self.host)
        self.assertFalse(stored)
        self.assertEqual(peers, [])
        self.assertIsNone(error)
        stored, peers, error = self.state.confirm_trust(self.client)
        self.assertTrue(stored)
        self.assertIsNone(error)
        self.assertEqual({p.device_id for p in peers}, {self.host_id, self.client_id})

    def test_trust_requires_both_endpoints_and_is_persisted(self):
        self.first_session()
        self.assertFalse(self.state.is_trusted_pair(self.host_id, self.client_id))
        stored, _peers, error = self.state.confirm_trust(self.host)
        self.assertFalse(stored)
        self.assertIsNone(error)
        self.assertFalse(self.state.is_trusted_pair(self.host_id, self.client_id))
        stored, peers, error = self.state.confirm_trust(self.client)
        self.assertTrue(stored)
        self.assertIsNone(error)
        self.assertTrue(self.state.is_trusted_pair(self.host_id, self.client_id))
        self.assertEqual({p.device_id for p in peers}, {self.host_id, self.client_id})
        # The WebSocket handler emits trust:stored after this state method returns.
        self.assertEqual({p.device_id for p in peers}, {self.host_id, self.client_id})

    def test_trusted_reconnect_survives_state_restart_without_pairing_code(self):
        self.trust_both()
        self.state.close_session(self.state.device_sessions[self.host_id], "test_complete")
        restarted = RelayState(self.db_path, pairing_ttl=300, request_ttl=60,
                               max_message_bytes=1024 * 1024)
        host = PeerConnection(self.host_id, "host", "Windows", FakeWebSocket())
        client = PeerConnection(self.client_id, "client", "macOS", FakeWebSocket())
        self.assertTrue(restarted.add_connection(host))
        self.assertTrue(restarted.add_connection(client))
        session, connected_host, error = restarted.request_trusted_session(client, self.host_id)
        self.assertIsNone(error)
        self.assertIs(connected_host, host)
        self.assertTrue(session.trusted)
        self.assertEqual(restarted.device_sessions[self.host_id], session.session_id)

    def test_untrusted_pair_and_revoked_device_are_rejected(self):
        session, host, error = self.state.request_trusted_session(self.client, self.host_id)
        self.assertIsNone(session)
        self.assertIsNone(host)
        self.assertEqual(error, "device_pair_not_trusted")
        self.trust_both()
        self.state.close_session(self.state.device_sessions[self.host_id], "test_complete")
        self.assertTrue(self.state.revoke_device(self.client_id))
        self.assertFalse(self.state.is_trusted_pair(self.host_id, self.client_id))
        session, host, error = self.state.request_trusted_session(self.client, self.host_id)
        self.assertIsNone(session)
        self.assertIsNone(host)
        self.assertEqual(error, "device_pair_not_trusted")

    def test_trusted_session_is_single_active_and_reusable_after_close(self):
        self.trust_both()
        self.state.close_session(self.state.device_sessions[self.host_id], "test_complete")
        session, host, error = self.state.request_trusted_session(self.client, self.host_id)
        self.assertIsNone(error)
        self.assertIs(host, self.host)
        second, _host, error = self.state.request_trusted_session(self.client, self.host_id)
        self.assertIsNone(second)
        self.assertEqual(error, "device_busy")
        self.state.close_session(session.session_id, "test_complete")
        third, _host, error = self.state.request_trusted_session(self.client, self.host_id)
        self.assertIsNone(error)
        self.assertIsNotNone(third)


