"""Founder setup entry point.

Milestone 1 part (Person 1): create the founder's P-256 key pair, publish
founder.pub, and issue a certificate for the server and for M1..Mn from the
public keys they created themselves with treasury.keygen.

Milestone 2 part (Person 2): shares, commitments and the vault go after the
certificate step in main().
"""
import argparse

from .certificates import create_certificate, save_certificate
from .config import CERT_EXPIRES, GROUP, PUBLIC_DIR, validate_group
from .keys import (generate_private_key, load_public_key, program_dir, public_key_to_pem,
                   save_private_key, save_public_key)
from .keygen import fingerprint
from .logging_utils import get_logger


def issue_certificates(log, n: int, expires: str) -> None:
    founder_key = generate_private_key()
    save_private_key(founder_key, program_dir("founder") / "founder.key")
    save_public_key(founder_key.public_key(), PUBLIC_DIR / "founder.pub")
    log.info("created founder key pair; published %s", PUBLIC_DIR / "founder.pub")

    for name in ["server"] + [f"M{i}" for i in range(1, n + 1)]:
        pub_file = PUBLIC_DIR / f"{name}.pub"
        if not pub_file.exists():
            raise SystemExit(f"missing {pub_file}: run  python -m treasury.keygen --name {name}  first")
        pem = public_key_to_pem(load_public_key(pub_file))
        cert = create_certificate(founder_key, name, pem, expires)
        save_certificate(cert)
        log.info("issued certificate for %s (group %s, expires %s, key fp %s)",
                 name, GROUP, expires, fingerprint(pem))


def main():
    parser = argparse.ArgumentParser(description="Treasury founder setup")
    parser.add_argument("--t", type=int, default=3)
    parser.add_argument("--n", type=int, default=5)
    parser.add_argument("--expires", default=CERT_EXPIRES,
                        help="certificate expiry date YYYY-MM-DD")
    args = parser.parse_args()
    validate_group()
    log = get_logger("founder")
    if not (1 <= args.t <= args.n):
        parser.error("require 1 <= t <= n")
    log.info("setup requested for threshold t=%d, n=%d", args.t, args.n)

    # ---- Milestone 1: certificates
    issue_certificates(log, args.n, args.expires)

    # ---- Milestone 2 (Person 2): shares, commitments, vault
    log.info("TODO (Milestone 2): member shares, commitments and encrypted vault")


if __name__ == "__main__":
    main()