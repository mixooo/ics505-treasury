"""Milestone 1: P-256 key pairs, PEM files and ECDSA signatures.

Every program (founder, server, M1..M5) owns one long-term P-256 key pair.
The private key is stored only in that program's own folder
runtime/data/<name>/; the public key is shared through a certificate.

Signatures are ECDSA with SHA-256 over canonical JSON bytes, sent as the
lowercase hex of the DER encoding (the same format voting.py uses).
"""
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .config import DATA_DIR
from .encoding import canonical_json


def generate_private_key() -> ec.EllipticCurvePrivateKey:
    """A fresh P-256 private key (uses the operating system's secure RNG)."""
    return ec.generate_private_key(ec.SECP256R1())


# ------------------------------------------------------------------ PEM text

def public_key_to_pem(public_key: ec.EllipticCurvePublicKey) -> str:
    return public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def public_key_from_pem(pem: str) -> ec.EllipticCurvePublicKey:
    """Load a PEM public key and insist that it is a P-256 key."""
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise ValueError("not a P-256 public key")
    return key


# ------------------------------------------------------------------ files

def program_dir(name: str) -> Path:
    """runtime/data/<name>/ : the private folder of one program."""
    path = Path(DATA_DIR) / name
    path.mkdir(parents=True, exist_ok=True)
    return path


def save_private_key(private_key: ec.EllipticCurvePrivateKey, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))


def load_private_key(path: Path) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("not a P-256 private key")
    return key


def save_public_key(public_key: ec.EllipticCurvePublicKey, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(public_key_to_pem(public_key), encoding="ascii")


def load_public_key(path: Path) -> ec.EllipticCurvePublicKey:
    return public_key_from_pem(Path(path).read_text(encoding="ascii"))


# ------------------------------------------------------------------ signatures

def sign_json(private_key: ec.EllipticCurvePrivateKey, value) -> str:
    """ECDSA-SHA256 signature on canonical_json(value), as DER hex."""
    return private_key.sign(canonical_json(value), ec.ECDSA(hashes.SHA256())).hex()


def verify_json(public_key: ec.EllipticCurvePublicKey, value, signature_hex: str) -> bool:
    """True only if signature_hex is a valid signature on canonical_json(value)."""
    try:
        public_key.verify(bytes.fromhex(signature_hex), canonical_json(value),
                          ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False