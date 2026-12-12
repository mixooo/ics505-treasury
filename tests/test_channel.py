"""Milestone 1, stages 2-3: signed handshake, session keys and AES-GCM frames."""
import socket
import threading
import unittest

from treasury.certificates import create_certificate
from treasury.channel import (ChannelError, HandshakeError, SecureChannel, derive_directional_keys,
                              member_handshake, server_handshake)
from treasury.config import GROUP
from treasury.keys import generate_private_key, public_key_to_pem, sign_json

MEMBERS = {"M1", "M2", "M3", "M4", "M5"}


def make_cert(signer, name, key, group=None):
    cert = create_certificate(signer, name, public_key_to_pem(key.public_key()), "2026-12-31").to_dict()
    if group is not None:                  # a certificate from another group
        cert["group"] = group
        cert["sig"] = sign_json(signer, {k: cert[k] for k in ("group", "name", "public_key", "expires")})
    return cert


class Pki:
    def __init__(self):
        self.founder = generate_private_key()
        self.server_key = generate_private_key()
        self.m1_key = generate_private_key()
        self.server_cert = make_cert(self.founder, "server", self.server_key)
        self.m1_cert = make_cert(self.founder, "M1", self.m1_key)


def run_handshake(pki, *, server_key=None, server_cert=None, member_cert=None,
                  member_weak=frozenset(), server_weak=frozenset()):
    """Run both sides over a socket pair; return (member_result, server_result).
    A result is a Connection or the exception that side raised."""
    left, right = socket.socketpair()
    left.settimeout(5)
    right.settimeout(5)
    results = {}

    def server_side():
        try:
            results["server"] = server_handshake(
                right, server_key or pki.server_key, server_cert or pki.server_cert,
                pki.founder.public_key(), MEMBERS, server_weak)
        except Exception as exc:          # noqa: BLE001 - recorded for the test
            results["server"] = exc
            right.close()

    thread = threading.Thread(target=server_side)
    thread.start()
    try:
        results["member"] = member_handshake(left, "M1", pki.m1_key, member_cert or pki.m1_cert,
                                             pki.founder.public_key(), member_weak)
    except Exception as exc:              # noqa: BLE001
        results["member"] = exc
        left.close()
    thread.join()
    return results["member"], results["server"]


class HandshakeTests(unittest.TestCase):
    def setUp(self):
        self.pki = Pki()

    def test_handshake_and_encrypted_messages_both_ways(self):
        member, server = run_handshake(self.pki)
        self.assertEqual(server.peer, "M1")
        self.assertEqual(member.peer, "server")
        member.send({"op": "ping", "n": 1})
        self.assertEqual(server.recv(), {"op": "ping", "n": 1})
        server.send({"ok": True})
        self.assertEqual(member.recv(), {"ok": True})
        member.send({"op": "ping", "n": 2})
        self.assertEqual(server.recv(), {"op": "ping", "n": 2})
        self.assertEqual(member.channel.send_counter, 2)
        self.assertEqual(server.channel.receive_counter, 2)

    def test_member_rejects_server_certificate_from_other_founder(self):
        mallory = generate_private_key()
        fake = make_cert(mallory, "server", self.pki.server_key)
        member, _ = run_handshake(self.pki, server_cert=fake)
        self.assertIsInstance(member, HandshakeError)
        self.assertIn("signature", str(member))

    def test_member_rejects_certificate_with_wrong_name(self):
        # M1's own (valid) certificate presented as if it were the server's
        member, _ = run_handshake(self.pki, server_cert=self.pki.m1_cert, server_key=self.pki.m1_key)
        self.assertIsInstance(member, HandshakeError)
        self.assertIn("wrong name", str(member))

    def test_server_rejects_member_certificate_from_other_group(self):
        other = make_cert(self.pki.founder, "M1", self.pki.m1_key, group="19007172-19007305-19008811")
        _, server = run_handshake(self.pki, member_cert=other)
        self.assertIsInstance(server, HandshakeError)
        self.assertIn("wrong group", str(server))

    def test_member_rejects_bad_server_handshake_signature(self):
        # Mallory shows the real server certificate but signs with her own key
        mallory = generate_private_key()
        member, _ = run_handshake(self.pki, server_key=mallory)
        self.assertIsInstance(member, HandshakeError)
        self.assertIn("signature", str(member))

    def test_member_rejects_missing_signature_unless_weak(self):
        weak = {"unsigned-handshake"}
        member, _ = run_handshake(self.pki, server_weak=weak)      # server does not sign
        self.assertIsInstance(member, HandshakeError)
        member, server = run_handshake(self.pki, server_weak=weak, member_weak=weak)
        self.assertEqual(server.peer, "M1")                        # A1 weakness: accepted


class FrameTests(unittest.TestCase):
    def setUp(self):
        k_ms, k_sm = derive_directional_keys(b"\x01" * 32, "M1", "04" + "aa" * 64, "04" + "bb" * 64)
        self.assertNotEqual(k_ms, k_sm)
        self.sender = SecureChannel(k_ms, k_sm)
        self.receiver = SecureChannel(k_sm, k_ms)

    def test_nonce_is_counter(self):
        f0 = self.sender.encrypt(b"a")
        f1 = self.sender.encrypt(b"b")
        self.assertEqual(f0[:12], (0).to_bytes(12, "big"))
        self.assertEqual(f1[:12], (1).to_bytes(12, "big"))

    def test_modified_frame_rejected(self):
        frame = bytearray(self.sender.encrypt(b'{"op":"spend","amount":50}'))
        frame[20] ^= 1
        with self.assertRaises(ChannelError):
            self.receiver.decrypt(bytes(frame))

    def test_replayed_frame_rejected(self):
        frame = self.sender.encrypt(b"hello")
        self.assertEqual(self.receiver.decrypt(frame), b"hello")
        with self.assertRaises(ChannelError):
            self.receiver.decrypt(frame)

    def test_skipped_frame_rejected(self):
        self.sender.encrypt(b"lost")
        with self.assertRaises(ChannelError):
            self.receiver.decrypt(self.sender.encrypt(b"next"))

    def test_keys_depend_on_group_transcript(self):
        a = derive_directional_keys(b"\x01" * 32, "M1", "04" + "aa" * 64, "04" + "bb" * 64)
        b = derive_directional_keys(b"\x01" * 32, "M2", "04" + "aa" * 64, "04" + "bb" * 64)
        self.assertNotEqual(a, b)
        self.assertIn("-", GROUP)


if __name__ == "__main__":
    unittest.main()