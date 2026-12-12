"""Milestone 1 certificates.

A certificate is {"group", "name", "public_key", "expires", "sig"}, where sig
is the founder's ECDSA signature on the canonical JSON bytes of the other four
fields. A program accepts a certificate only if the founder's signature
verifies, group equals our GROUP, the name is the one it expects, and the
certificate has not expired.
"""
from dataclasses import asdict, dataclass
from datetime import date

from .config import GROUP
from .keys import public_key_from_pem, sign_json, verify_json

CERT_FIELDS = ("group", "name", "public_key", "expires")


@dataclass
class Certificate:
    group: str
    name: str
    public_key: str
    expires: str
    sig: str = ""

    def unsigned_fields(self) -> dict:
        return {k: v for k, v in asdict(self).items() if k != "sig"}

    def to_dict(self) -> dict:
        return asdict(self)


def create_certificate(founder_private_key, name: str, public_key_pem: str,
                       expires: str) -> Certificate:
    """The founder signs canonical_json of the four fields (GROUP included)."""
    cert = Certificate(group=GROUP, name=name, public_key=public_key_pem, expires=expires)
    cert.sig = sign_json(founder_private_key, cert.unsigned_fields())
    return cert


def check_certificate(certificate: dict, founder_public_key, expected_name: str,
                      today: date | None = None) -> tuple[bool, str]:
    """Run every certificate check; return (accepted, reason for the log)."""
    if not isinstance(certificate, dict) or set(certificate) != set(CERT_FIELDS) | {"sig"}:
        return False, "malformed certificate"
    if not all(isinstance(certificate[k], str) for k in (*CERT_FIELDS, "sig")):
        return False, "malformed certificate"

    unsigned = {k: certificate[k] for k in CERT_FIELDS}
    if not verify_json(founder_public_key, unsigned, certificate["sig"]):
        return False, "founder signature INVALID"
    if certificate["group"] != GROUP:
        return False, f"wrong group {certificate['group']} (expected {GROUP})"
    if certificate["name"] != expected_name:
        return False, f"wrong name {certificate['name']} (expected {expected_name})"
    try:
        expires = date.fromisoformat(certificate["expires"])
    except ValueError:
        return False, "unreadable expiry date"
    if (today or date.today()) > expires:
        return False, f"expired on {certificate['expires']}"
    try:
        public_key_from_pem(certificate["public_key"])
    except ValueError:
        return False, "public key is not a P-256 key"
    return True, f"certificate OK (group {GROUP}), founder signature OK"


def verify_certificate(certificate: dict, founder_public_key, expected_name: str,
                       today: date | None = None) -> bool:
    return check_certificate(certificate, founder_public_key, expected_name, today)[0]


# ------------------------------------------------------------------ files
# Certificates and founder.pub are public: they live in runtime/public/.

import json as _json
from .config import PUBLIC_DIR
from .keys import load_public_key


def certificate_path(name: str):
    return PUBLIC_DIR / f"{name}.cert.json"


def save_certificate(cert: Certificate) -> None:
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    certificate_path(cert.name).write_text(_json.dumps(cert.to_dict(), indent=2), encoding="utf-8")


def load_certificate(name: str) -> dict:
    return _json.loads(certificate_path(name).read_text(encoding="utf-8"))


def load_founder_public_key():
    """founder.pub, which every program receives at setup."""
    return load_public_key(PUBLIC_DIR / "founder.pub")