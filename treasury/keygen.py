"""Milestone 1: each program creates its OWN long-term P-256 key pair.

    python -m treasury.keygen --name server
    python -m treasury.keygen --name M1

The private key stays in runtime/data/<name>/<name>.key (only this program
reads it). The public key is written to runtime/public/<name>.pub, which
stands for handing it to the founder so the founder can certify it.
"""
import argparse
import hashlib

from .config import PUBLIC_DIR, validate_group
from .keys import generate_private_key, program_dir, public_key_to_pem, save_private_key, save_public_key
from .logging_utils import get_logger


def fingerprint(pem: str) -> str:
    """First 8 hex digits of SHA-256 of the PEM text, for the logs."""
    return hashlib.sha256(pem.encode("ascii")).hexdigest()[:8]


def main() -> None:
    parser = argparse.ArgumentParser(description="Create this program's P-256 key pair")
    parser.add_argument("--name", required=True, help="server, M1, M2, ...")
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)

    key = generate_private_key()
    save_private_key(key, program_dir(args.name) / f"{args.name}.key")
    save_public_key(key.public_key(), PUBLIC_DIR / f"{args.name}.pub")
    log.info("created P-256 key pair: private key in %s, public key %s (fp %s)",
             program_dir(args.name) / f"{args.name}.key", PUBLIC_DIR / f"{args.name}.pub",
             fingerprint(public_key_to_pem(key.public_key())))


if __name__ == "__main__":
    main()