"""Milestone 1 secure channel: signed ephemeral ECDH handshake + AES-256-GCM.

Handshake (one per TCP connection, all three messages are cleartext JSON):
  1. member -> server  {"cert": member certificate, "X": X}
  2. server -> member  {"cert": server certificate, "Y": Y,
                        "sig": server ECDSA sig on ["hs-server", GROUP, member, X, Y]}
  3. member -> server  {"sig": member ECDSA sig on ["hs-member", GROUP, member, X, Y]}
X = xP and Y = yP are fresh P-256 points (hex of the uncompressed point).

Keys: ECDH(x, Y) = ECDH(y, X) -> HKDF-SHA256, no salt,
  info = "ICS505|" + GROUP + "|channel|" || SHA-256(canonical ["hs", GROUP, member, X, Y])
  64 bytes: first 32 = member->server key, last 32 = server->member key.

Frames after the handshake: 12-byte big-endian counter nonce || AES-GCM ciphertext.
Each direction counts 0, 1, 2, ...; any skipped, repeated or modified frame
closes the connection.

Weak modes (only with --weak):
  unsigned-handshake  nobody signs or checks the handshake signatures (attack A1)
  no-encryption       frames are sent as plain JSON (capture 1_plain.pcapng)
"""
import json
import socket

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .certificates import check_certificate
from .config import GROUP
from .encoding import canonical_json, sha256
from .framing import ProtocolError, recv_frame, recv_json, send_frame, send_json
from .keys import public_key_from_pem, sign_json, verify_json


class HandshakeError(ProtocolError):
    """The handshake failed: the connection must be closed."""


class ChannelError(ProtocolError):
    """A frame was modified, replayed or out of order: close the connection."""


# ---------------------------------------------------------------- points and keys

def generate_p256_keypair() -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    """A fresh (ephemeral) P-256 key pair."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    return private_key, private_key.public_key()


def point_to_hex(public_key: ec.EllipticCurvePublicKey) -> str:
    """Hex of the uncompressed point 04 || x || y (65 bytes)."""
    return public_key.public_bytes(serialization.Encoding.X962,
                                   serialization.PublicFormat.UncompressedPoint).hex()


def point_from_hex(point_hex: str) -> ec.EllipticCurvePublicKey:
    """Load a received point; raises HandshakeError if it is not on P-256."""
    try:
        data = bytes.fromhex(point_hex)
        if len(data) != 65 or data[0] != 4:
            raise ValueError("not an uncompressed point")
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data)
    except (ValueError, TypeError) as exc:
        raise HandshakeError(f"invalid P-256 point: {exc}") from exc


def build_handshake_transcript(member_name: str, X_hex: str, Y_hex: str) -> list:
    """Return the exact transcript list specified in the project handout."""
    return ["hs", GROUP, member_name, X_hex, Y_hex]


def server_sig_transcript(member_name: str, X_hex: str, Y_hex: str) -> list:
    return ["hs-server", GROUP, member_name, X_hex, Y_hex]


def member_sig_transcript(member_name: str, X_hex: str, Y_hex: str) -> list:
    return ["hs-member", GROUP, member_name, X_hex, Y_hex]


def derive_directional_keys(shared_secret: bytes, member_name: str,
                            X_hex: str, Y_hex: str) -> tuple[bytes, bytes]:
    """HKDF-SHA256 -> (member->server key, server->member key), 32 bytes each."""
    transcript_hash = sha256(canonical_json(build_handshake_transcript(member_name, X_hex, Y_hex)))
    info = ("ICS505|" + GROUP + "|channel|").encode("utf-8") + transcript_hash
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=info).derive(shared_secret)
    return okm[:32], okm[32:]


# ---------------------------------------------------------------- AES-GCM frames

class SecureChannel:
    """AES-256-GCM frames with strict per-direction counters.

    Frame = 12-byte nonce || ciphertext+tag. The nonce is the 96-bit
    big-endian counter, starting at zero in each direction.
    """

    def __init__(self, send_key: bytes, receive_key: bytes):
        self.send_key = send_key
        self.receive_key = receive_key
        self.send_counter = 0
        self.receive_counter = 0
        self._send_aead = AESGCM(send_key)
        self._receive_aead = AESGCM(receive_key)

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = self.send_counter.to_bytes(12, "big")
        self.send_counter += 1
        return nonce + self._send_aead.encrypt(nonce, plaintext, None)

    def decrypt(self, frame: bytes) -> bytes:
        if len(frame) < 12 + 16:
            raise ChannelError("frame too short")
        counter = int.from_bytes(frame[:12], "big")
        if counter != self.receive_counter:
            raise ChannelError(f"nonce counter {counter}, expected {self.receive_counter} "
                               "(replayed or skipped frame)")
        try:
            plaintext = self._receive_aead.decrypt(frame[:12], frame[12:], None)
        except InvalidTag as exc:
            raise ChannelError(f"frame {counter}: AES-GCM tag check FAILED (frame was modified)") from exc
        self.receive_counter += 1
        return plaintext


class Connection:
    """What the rest of the project uses after the handshake.

        conn.send({"op": ...})     encrypt and send one JSON message
        conn.recv() -> dict|None   receive, check and decrypt one message
        conn.peer                  verified name of the other side ("server", "M1", ...)
        conn.member                name of the member on this connection
    """

    def __init__(self, sock: socket.socket, channel: SecureChannel | None,
                 peer: str, member: str, logger=None):
        self.sock = sock
        self.channel = channel          # None only in --weak no-encryption
        self.peer = peer
        self.member = member
        self.logger = logger

    def send(self, message: dict) -> None:
        data = json.dumps(message, separators=(",", ":")).encode("utf-8")
        if self.channel is not None:
            frame = self.channel.encrypt(data)
            if self.logger:
                self.logger.info("sent encrypted frame %d to %s (%d bytes)",
                                 self.channel.send_counter - 1, self.peer, len(frame))
            send_frame(self.sock, frame)
        else:
            send_frame(self.sock, data)

    def recv(self) -> dict | None:
        frame = recv_frame(self.sock)
        if frame is None:
            return None
        data = self.channel.decrypt(frame) if self.channel is not None else frame
        try:
            message = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ChannelError("decrypted frame is not JSON") from exc
        if not isinstance(message, dict):
            raise ChannelError("message is not a JSON object")
        return message

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------- handshake

def _log(logger, text, *args):
    if logger:
        logger.info(text, *args)


def _shared_secret(private_key: ec.EllipticCurvePrivateKey, peer_point_hex: str) -> bytes:
    return private_key.exchange(ec.ECDH(), point_from_hex(peer_point_hex))


def member_handshake(sock: socket.socket, member_name: str, member_key, member_cert: dict,
                     founder_public_key, weak: set[str] = frozenset(), logger=None) -> Connection:
    """Member side. Returns a Connection to the verified server, or raises HandshakeError.

    member_key may be None only with --weak unsigned-handshake (Mallory uses that).
    """
    unsigned = "unsigned-handshake" in weak

    # 1. fresh x, X = xP
    x, X_pub = generate_p256_keypair()
    X = point_to_hex(X_pub)
    send_json(sock, {"cert": member_cert, "X": X})
    _log(logger, "handshake: sent certificate and X=%s", X[2:10])

    # 2. server certificate, Y and signature
    msg = recv_json(sock)
    if not isinstance(msg, dict) or not isinstance(msg.get("Y"), str):
        raise HandshakeError("bad handshake message 2")
    ok, reason = check_certificate(msg.get("cert"), founder_public_key, "server")
    if not ok:
        raise HandshakeError(f"server certificate rejected: {reason}")
    Y = msg["Y"]
    point_from_hex(Y)
    if unsigned:
        _log(logger, "handshake: server %s, Y=%s, signature NOT CHECKED (--weak unsigned-handshake)",
             reason, Y[2:10])
    else:
        server_pub = public_key_from_pem(msg["cert"]["public_key"])
        sig = msg.get("sig")
        if not isinstance(sig, str) or not verify_json(
                server_pub, server_sig_transcript(member_name, X, Y), sig):
            raise HandshakeError("server handshake signature missing or INVALID")
        _log(logger, "handshake: server %s, Y=%s, server signature OK", reason, Y[2:10])

    # 3. member signature
    if unsigned:
        send_json(sock, {"sig": None})
    else:
        send_json(sock, {"sig": sign_json(member_key, member_sig_transcript(member_name, X, Y))})

    # keys
    shared = _shared_secret(x, Y)
    del x                                   # erase the ephemeral secret
    k_ms, k_sm = derive_directional_keys(shared, member_name, X, Y)
    del shared
    _log(logger, "handshake complete: keys derived (m->s %s, s->m %s), x erased",
         sha256(k_ms).hex()[:8], sha256(k_sm).hex()[:8])
    channel = None if "no-encryption" in weak else SecureChannel(k_ms, k_sm)
    return Connection(sock, channel, peer="server", member=member_name, logger=logger)


def server_handshake(sock: socket.socket, server_key, server_cert: dict, founder_public_key,
                     allowed_members, weak: set[str] = frozenset(), logger=None) -> Connection:
    """Server side. Returns a Connection to the verified member, or raises HandshakeError.

    server_key may be None only with --weak unsigned-handshake (Mallory uses that).
    """
    unsigned = "unsigned-handshake" in weak

    # 1. member certificate and X
    msg = recv_json(sock)
    if not isinstance(msg, dict) or not isinstance(msg.get("X"), str) or not isinstance(msg.get("cert"), dict):
        raise HandshakeError("bad handshake message 1")
    name = msg["cert"].get("name")
    if name not in allowed_members:
        raise HandshakeError(f"unknown member name {name!r}")
    ok, reason = check_certificate(msg["cert"], founder_public_key, name)
    if not ok:
        raise HandshakeError(f"certificate of {name} rejected: {reason}")
    X = msg["X"]
    point_from_hex(X)

    # 2. fresh y, Y = yP, signed
    y, Y_pub = generate_p256_keypair()
    Y = point_to_hex(Y_pub)
    reply = {"cert": server_cert, "Y": Y}
    if not unsigned:
        reply["sig"] = sign_json(server_key, server_sig_transcript(name, X, Y))
    send_json(sock, reply)

    # 3. member signature
    msg3 = recv_json(sock)
    if not isinstance(msg3, dict):
        raise HandshakeError("bad handshake message 3")
    if unsigned:
        _log(logger, "handshake from %s: %s, X=%s, signature NOT CHECKED (--weak unsigned-handshake)",
             name, reason, X[2:10])
    else:
        member_pub = public_key_from_pem(msg["cert"]["public_key"])
        sig = msg3.get("sig")
        if not isinstance(sig, str) or not verify_json(
                member_pub, member_sig_transcript(name, X, Y), sig):
            raise HandshakeError(f"handshake signature of {name} missing or INVALID")
        _log(logger, "handshake from %s: %s, X=%s, member signature OK", name, reason, X[2:10])

    shared = _shared_secret(y, X)
    del y                                   # erase the ephemeral secret
    k_ms, k_sm = derive_directional_keys(shared, name, X, Y)
    del shared
    _log(logger, "handshake with %s complete: keys derived (m->s %s, s->m %s), y erased",
         name, sha256(k_ms).hex()[:8], sha256(k_sm).hex()[:8])
    channel = None if "no-encryption" in weak else SecureChannel(k_sm, k_ms)
    return Connection(sock, channel, peer=name, member=name, logger=logger)