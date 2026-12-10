"""Milestone 3: encrypted yes/no ballots that are added up without being opened.

A ballot encrypts v (1 = yes, 0 = no) under the treasury public key h, "in the
exponent":
    c1 = g^r,  c2 = g^v * h^r  mod p        (fresh random r for every ballot)

Multiplying ballots adds the votes, because exponents add:
    C1 = prod c1 = g^(sum r),  C2 = prod c2 = g^(sum v) * h^(sum r)

So (C1, C2) encrypts g^T, where T is the number of yes votes. Only this
aggregate is decrypted (threshold decryption from Milestone 2 gives
D = C1^s), and T is found by trying 0, 1, ..., n.

This module only needs the group parameters (p, q, g) and the public key h,
so it does not depend on the Milestone 1/2 code.
"""
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .encoding import canonical_json


# ---------------------------------------------------------------- encryption

def encrypt_vote(vote: int, public_key: int, p: int, q: int, g: int) -> tuple[int, int]:
    """ElGamal-style encryption of v in {0,1}: (g^r, g^v * h^r) mod p."""
    if vote not in (0, 1):
        raise ValueError("a vote must be 0 (no) or 1 (yes)")
    r = secrets.randbelow(q - 1) + 1          # r in [1, q-1]
    c1 = pow(g, r, p)
    c2 = pow(g, vote, p) * pow(public_key, r, p) % p
    return c1, c2


# ---------------------------------------------------------------- signatures

def ballot_transcript(group: str, member_name: str, vote_number: int,
                      c1: int, c2: int) -> list:
    return ["ballot", group, member_name, vote_number, c1, c2]


def sign_ballot(private_key: ec.EllipticCurvePrivateKey, group: str, member_name: str,
                vote_number: int, c1: int, c2: int) -> str:
    """ECDSA-SHA256 signature over the canonical ballot transcript (hex)."""
    message = canonical_json(ballot_transcript(group, member_name, vote_number, c1, c2))
    return private_key.sign(message, ec.ECDSA(hashes.SHA256())).hex()


def verify_ballot(public_key: ec.EllipticCurvePublicKey, group: str, member_name: str,
                  vote_number: int, c1: int, c2: int, signature: str,
                  already_voted: set[str], p: int, q: int) -> bool:
    """Accept a ballot only if it is well formed, correctly signed, and the
    member has not voted yet in this vote. Records the member on success."""
    if member_name in already_voted:
        return False
    for c in (c1, c2):                        # both parts must be group elements
        if not (1 < c < p) or pow(c, q, p) != 1:
            return False
    message = canonical_json(ballot_transcript(group, member_name, vote_number, c1, c2))
    try:
        public_key.verify(bytes.fromhex(signature), message, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    already_voted.add(member_name)
    return True


# ---------------------------------------------------------------- tallying

def multiply_ballots(ballots: list[tuple[int, int]], p: int) -> tuple[int, int]:
    """Homomorphic aggregation: (prod c1, prod c2) encrypts g^(sum of votes)."""
    C1, C2 = 1, 1
    for c1, c2 in ballots:
        C1 = C1 * c1 % p
        C2 = C2 * c2 % p
    return C1, C2


def remove_mask(C2: int, D: int, p: int) -> int:
    """g^T = C2 / D, where D = C1^s comes from threshold decryption."""
    return C2 * pow(D, -1, p) % p


def find_total(g_T: int, n: int, p: int, g: int) -> int | None:
    """Find T in 0..n with g^T = g_T, or None if nothing fits (bad decryption)."""
    value = 1
    for T in range(n + 1):
        if value == g_T:
            return T
        value = value * g % p
    return None


def vote_passes(total_yes: int, t: int) -> bool:
    """The spending request passes if at least t members voted yes."""
    return total_yes >= t
