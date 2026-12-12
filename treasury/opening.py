"""Milestone 2: verifiable decryption shares and threshold combination. A5 is mandatory.

A ciphertext under the treasury key h = g^s has the form (c1, c2) = (g^r, M * h^r).
Opening it needs D = c1^s = h^r. No one knows s, so instead:

1. Member i (share s_i) sends its decryption share  d_i = c1^(s_i) mod p
   together with a Chaum-Pedersen proof that it used the SAME s_i that is
   behind its public verification key Y_i = g^(s_i):
       pick fresh random w,  A = g^w,  B = c1^w
       e = H("dec-share", i, Y_i, c1, d_i, A, B)        (GROUP enters through H)
       z = w + e * s_i  mod q
   Verifier checks both equations:
       g^z  == A * Y_i^e   (mod p)
       c1^z == B * d_i^e   (mod p)
   Why it works: g^z = g^w * (g^s_i)^e and c1^z = c1^w * (c1^s_i)^e.
   A cheater who sends d_i = c1^x with x != s_i cannot answer: one z would
   have to satisfy both equations for two different logarithms.
   Why s_i stays secret: z is masked by the fresh random w.

2. With t accepted shares from the set S, Lagrange "in the exponent":
       D = prod_{i in S} d_i^(lambda_i) = c1^(sum lambda_i s_i) = c1^s
   so the ciphertext opens, and s itself is never computed.
"""
import secrets

from .encoding import H
from .login import is_group_element
from .sharing import lagrange_coefficient, verification_key


def proof_challenge(member_index: int, Y: int, c1: int, d: int, A: int, B: int, q: int) -> int:
    """e = H("dec-share", i, Y_i, c1, d_i, A, B) mod q.
    TODO(check against the Milestone 2 handout): label and order of the values."""
    return H("dec-share", member_index, Y, c1, d, A, B, q=q)


def make_decryption_share(share: int, member_index: int, c1: int, p: int, q: int, g: int,
                          commitments: list[int]) -> dict:
    """Member side: d_i = c1^(s_i) plus the equality-of-discrete-logs proof (A, B, z)."""
    if not is_group_element(c1, p, q):
        raise ValueError("c1 is not a group element; refusing to use my share on it")
    Y = verification_key(member_index, commitments, p, q)
    d = pow(c1, share, p)
    w = secrets.randbelow(q - 1) + 1
    A, B = pow(g, w, p), pow(c1, w, p)
    e = proof_challenge(member_index, Y, c1, d, A, B, q)
    z = (w + e * share) % q
    return {"index": member_index, "d": d, "A": A, "B": B, "z": z}


def verify_decryption_share(dec_share: dict, c1: int, commitments: list[int],
                            p: int, q: int, g: int) -> tuple[bool, str]:
    """Verifier side: check group elements and both proof equations. Returns (ok, reason)."""
    try:
        i, d, A, B, z = (dec_share[k] for k in ("index", "d", "A", "B", "z"))
    except (KeyError, TypeError):
        return False, "missing decryption proof"
    if not (isinstance(i, int) and i >= 1):
        return False, "bad member index"
    for name, value in (("c1", c1), ("d", d), ("A", A), ("B", B)):
        if not is_group_element(value, p, q):
            return False, f"{name} is not a group element"
    if not (isinstance(z, int) and 0 <= z < q):
        return False, "z out of range"
    Y = verification_key(i, commitments, p, q)
    e = proof_challenge(i, Y, c1, d, A, B, q)
    if pow(g, z, p) != A * pow(Y, e, p) % p:
        return False, "proof equation g^z = A*Y^e fails"
    if pow(c1, z, p) != B * pow(d, e, p) % p:
        return False, "proof equation c1^z = B*d^e fails"
    return True, "proof OK"


def select_shares(dec_shares: list[dict], c1: int, commitments: list[int], t: int,
                  p: int, q: int, g: int, check_proofs: bool = True,
                  log=None) -> list[dict]:
    """Pick t shares from distinct members, rejecting invalid ones.

    check_proofs=False is the deliberately weakened A5 mode (--weak no-proof):
    every share is trusted without checking its proof.
    Raises ValueError if fewer than t acceptable shares remain.
    """
    accepted, seen = [], set()
    for s in dec_shares:
        i = s.get("index") if isinstance(s, dict) else None
        if i in seen:
            reason, ok = "duplicate contribution from this member", False
        elif check_proofs:
            ok, reason = verify_decryption_share(s, c1, commitments, p, q, g)
        else:
            ok, reason = True, "WEAK no-proof: accepted without checking"
        if log:
            log.info("decryption share from M%s: %s (%s)", i, "ACCEPTED" if ok else "REJECTED", reason)
        if ok:
            accepted.append(s)
            seen.add(i)
            if len(accepted) == t:
                return accepted
    raise ValueError(f"only {len(accepted)} acceptable decryption shares, need {t}")


def combine_decryption_shares(dec_shares: list[dict], p: int, q: int) -> int:
    """D = prod d_i^(lambda_i) mod p = c1^s, from t accepted shares."""
    indices = [s["index"] for s in dec_shares]
    D = 1
    for s in dec_shares:
        lam = lagrange_coefficient(s["index"], indices, q)
        D = D * pow(s["d"], lam, p) % p
    return D
