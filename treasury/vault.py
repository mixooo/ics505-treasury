"""Milestone 2: the encrypted treasury vault.

Hybrid encryption, so a whole file can be locked under the treasury key h = g^s:

  1. Vault key material: a random group element m = g^u  (u random in [1, q-1]).
  2. ElGamal-encrypt m under h:   c1 = g^r,  c2 = m * h^r  (mod p)   (fresh random r)
  3. File key = HKDF-SHA256(m) -> 32 bytes;  AES-256-GCM encrypts the file.
     GROUP is in the HKDF info and in the GCM associated data, so a vault made
     for another group (or with c1/c2 swapped) does not open.

Opening needs D = c1^s, which only t members together can produce (opening.py):
     m = c2 * D^(-1),  file key = HKDF(m),  AES-GCM decrypt (which also detects tampering).

The handout fixes m, c1, c2 and "HKDF + AES-256-GCM". Our choices for what it leaves
open: HKDF-SHA256, no salt, info "ICS505|GROUP|vault-key", input m as 256 big-endian
bytes; 12-byte random GCM nonce; associated data ["vault", GROUP, c1, c2].
"""
import json
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import GROUP
from .login import is_group_element


def _element_bytes(x: int, p: int) -> bytes:
    """Fixed-length big-endian encoding of a group element (256 bytes for 2048-bit p)."""
    return x.to_bytes((p.bit_length() + 7) // 8, "big")


def file_key(m: int, p: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=f"ICS505|{GROUP}|vault-key".encode()).derive(_element_bytes(m, p))


def _aad(c1: int, c2: int) -> bytes:
    return json.dumps(["vault", GROUP, format(c1, "x"), format(c2, "x")],
                      separators=(",", ":")).encode()


def create_vault(plaintext: bytes, h: int, p: int, q: int, g: int) -> dict:
    """Founder side. Returns the public vault record; u, r and m are not kept."""
    if not is_group_element(h, p, q):
        raise ValueError("treasury public key h is not a group element")
    u = secrets.randbelow(q - 1) + 1
    m = pow(g, u, p)
    r = secrets.randbelow(q - 1) + 1
    c1, c2 = pow(g, r, p), m * pow(h, r, p) % p
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(file_key(m, p)).encrypt(nonce, plaintext, _aad(c1, c2))
    del u, m, r                                 # temporary secrets: not stored anywhere
    return {"group": GROUP, "c1": format(c1, "x"), "c2": format(c2, "x"),
            "nonce": nonce.hex(), "ciphertext": ciphertext.hex()}


def vault_c1(vault: dict, p: int, q: int) -> int:
    """The value members compute their decryption shares on."""
    c1 = int(vault["c1"], 16)
    if not is_group_element(c1, p, q):
        raise ValueError("vault c1 is not a group element")
    return c1


def open_vault(vault: dict, D: int, p: int) -> bytes:
    """Server side, after threshold decryption gave D = c1^s.

    Raises cryptography.exceptions.InvalidTag if D is wrong or the vault was changed.
    """
    c1, c2 = int(vault["c1"], 16), int(vault["c2"], 16)
    m = c2 * pow(D, -1, p) % p
    return AESGCM(file_key(m, p)).decrypt(bytes.fromhex(vault["nonce"]),
                                          bytes.fromhex(vault["ciphertext"]), _aad(c1, c2))


def save_vault(vault: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(vault, indent=2), encoding="utf-8")


def load_vault(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))
