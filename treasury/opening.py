"""Milestone 2: verifiable decryption shares and threshold combination. A5 is mandatory.

A ciphertext under the treasury key h = g^s has the form (c1, c2) = (g^r, M * h^r).
Opening it needs D = c1^s = h^r. No one knows s, so instead:

1. Member i (share s_i) sends its decryption share  d_i = c1^(s_i) mod p
   together with a Chaum-Pedersen proof that it used the SAME s_i that is
   behind its public verification key h_i = g^(s_i)   (Milestone 2, steps 5-6):
       pick fresh random w,  T_1 = g^w,  T_2 = c1^w
       e = H("dec", i, c_1, h_i, d_i, T_1, T_2)          (GROUP enters through H)
       z = w + e * s_i  mod q
   Verifier checks both equations:
       g^z  == T_1 * h_i^e   (mod p)
       c1^z == T_2 * d_i^e   (mod p)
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


def proof_challenge(member_index: int, c1: int, h_i: int, d: int, T1: int, T2: int, q: int) -> int:
    """e = H("dec", i, c_1, h_i, d_i, T_1, T_2) mod q, exactly as in the Milestone 2 handout."""
    return H("dec", member_index, c1, h_i, d, T1, T2, q=q)


def make_decryption_share(share: int, member_index: int, c1: int, p: int, q: int, g: int,
                          commitments: list[int]) -> dict:
    """Member side: d_i = c1^(s_i) plus the equality-of-discrete-logs proof (T1, T2, z)."""
    if not is_group_element(c1, p, q):
        raise ValueError("c1 is not a group element; refusing to use my share on it")
    h_i = verification_key(member_index, commitments, p, q)
    d = pow(c1, share, p)
    w = secrets.randbelow(q - 1) + 1
    T1, T2 = pow(g, w, p), pow(c1, w, p)
    e = proof_challenge(member_index, c1, h_i, d, T1, T2, q)
    z = (w + e * share) % q
    return {"index": member_index, "d": d, "T1": T1, "T2": T2, "z": z}


def verify_decryption_share(dec_share: dict, c1: int, commitments: list[int],
                            p: int, q: int, g: int) -> tuple[bool, str]:
    """Verifier side: check group elements and both proof equations. Returns (ok, reason)."""
    try:
        i, d, T1, T2, z = (dec_share[k] for k in ("index", "d", "T1", "T2", "z"))
    except (KeyError, TypeError):
        return False, "missing decryption proof"
    if not (isinstance(i, int) and i >= 1):
        return False, "bad member index"
    for name, value in (("c1", c1), ("d", d), ("T1", T1), ("T2", T2)):
        if not is_group_element(value, p, q):
            return False, f"{name} is not a group element"
    if not (isinstance(z, int) and 0 <= z < q):
        return False, "z out of range"
    h_i = verification_key(i, commitments, p, q)
    e = proof_challenge(i, c1, h_i, d, T1, T2, q)
    if pow(g, z, p) != T1 * pow(h_i, e, p) % p:
        return False, "proof FAILED: g^z != T1*h_i^e"
    if pow(c1, z, p) != T2 * pow(d, e, p) % p:
        return False, "proof FAILED: c1^z != T2*d_i^e"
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
