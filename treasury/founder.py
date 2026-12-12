"""Founder setup entry point.

Milestone 1 part (Person 1): create the founder's P-256 key pair, publish
founder.pub, and issue a certificate for the server and for M1..Mn from the
public keys they created themselves with treasury.keygen.

Milestone 2 part (Person 2): after the certificates, the founder
  - picks the treasury secret s and a random degree-(t-1) polynomial f with f(0)=s,
  - publishes the signed commitments C_j = g^a_j (runtime/public/commitments.json;
    C_0 = g^s is the treasury public key h used by the vault and by the vote),
  - hands share s_i = f(i) to member Mi (runtime/data/Mi/Mi.share),
  - picks u, m = g^u, encrypts m as (c1, c2) = (g^r, m*h^r) and the treasure file
    with AES-256-GCM under HKDF(m) into runtime/public/vault.json,
  - and then erases s, a_1..a_{t-1}, u and r (and the shares).
"""
import argparse
import json
import secrets
from pathlib import Path

from .certificates import create_certificate, save_certificate
from .config import CERT_EXPIRES, G, GROUP, P, PUBLIC_DIR, Q, validate_group
from .keys import (generate_private_key, load_private_key, load_public_key, program_dir,
                   public_key_to_pem, save_private_key, save_public_key)
from .keygen import fingerprint
from .logging_utils import get_logger
from .sharing import make_commitments, make_shares, verification_key
from .vault import create_vault, save_vault
from .vote_ops import save_commitments

DEFAULT_TREASURE = b"GIU Student Club treasury\nBalance: 12,500 EGP\nSafe code: 4-7-1-9 (demo)\n"


def short(value: int) -> str:
    return format(value, "x")[:8]


def setup_treasury(log, t: int, n: int, treasure: Path | None) -> None:
    """Milestone 2 founder setup: commitments, member shares and the vault."""
    founder_key = load_private_key(program_dir("founder") / "founder.key")

    s = secrets.randbelow(Q - 1) + 1
    coefficients, shares = make_shares(s, t, n, Q)
    commitments = make_commitments(coefficients, P, G)
    save_commitments(founder_key, t, n, commitments)
    log.info("published signed commitments C_0..C_%d (t=%d, n=%d): %s",
             t - 1, t, n, " ".join(short(C) for C in commitments))
    log.info("treasury public key h = C_0 = g^s = %s", short(commitments[0]))

    for i, s_i in enumerate(shares, start=1):
        name = f"M{i}"
        (program_dir(name) / f"{name}.share").write_text(
            json.dumps({"index": i, "share": format(s_i, "x")}), encoding="ascii")
        log.info("handed share to %s (file only for %s); its verification key h_%d = %s",
                 name, name, i, short(verification_key(i, commitments, P, Q)))

    plaintext = treasure.read_bytes() if treasure else DEFAULT_TREASURE
    vault = create_vault(plaintext, commitments[0], P, Q, G)
    save_vault(vault, PUBLIC_DIR / "vault.json")
    log.info("encrypted %d-byte treasure into %s (c1=%s, c2=%s)", len(plaintext),
             PUBLIC_DIR / "vault.json", vault["c1"][:8], vault["c2"][:8])

    # The founder must not keep the secret or any temporary setup value.
    del s, coefficients, shares, plaintext
    log.info("founder erased s, a_1..a_%d, u, r and all shares; "
             "only the public commitments and the encrypted vault remain", t - 1)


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
    parser.add_argument("--treasure", type=Path, default=None,
                        help="file to lock in the vault (default: a short demo text)")
    args = parser.parse_args()
    validate_group()
    log = get_logger("founder")
    if not (1 <= args.t <= args.n):
        parser.error("require 1 <= t <= n")
    log.info("setup requested for threshold t=%d, n=%d", args.t, args.n)

    # ---- Milestone 1: certificates
    issue_certificates(log, args.n, args.expires)

    # ---- Milestone 2 (Person 2): shares, commitments, vault
    setup_treasury(log, args.t, args.n, args.treasure)


if __name__ == "__main__":
    main()