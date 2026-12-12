"""Milestone 1 zero-knowledge login (Schnorr proof of knowledge of x_M).

Registration: the member picks a login secret x_M in Z_q (separate from its
ECDSA key) and sends X_M = g^x_M mod p to the server once.

Interactive login:
    member -> server  R = g^k mod p            (fresh random k)
    server -> member  e = random 128-bit challenge
    member -> server  z = k + e*x_M mod q
    server accepts iff g^z == R * X_M^e mod p

Non-interactive login:
    server -> member  N = fresh random 128-bit value
    member -> server  (R, z) with e = H("login", name, X_M, R, N), z = k + e*x_M mod q
    server recomputes e, checks g^z == R * X_M^e mod p, and accepts each N once.

Why it works: g^z = g^(k + e x_M) = g^k * (g^x_M)^e = R * X_M^e.
Why x_M stays secret: z is masked by the fresh random k, so (R, e, z) looks
like random numbers that anyone could produce without knowing x_M.
"""
import secrets

from .encoding import H

CHALLENGE_BITS = 128


def is_group_element(u, p: int, q: int) -> bool:
    """Overview rule: accept u only if 1 < u < p and u^q mod p == 1."""
    return isinstance(u, int) and 1 < u < p and pow(u, q, p) == 1


def random_exponent(q: int) -> int:
    """A secret random number in [1, q-1], from the secrets module."""
    return secrets.randbelow(q - 1) + 1


def register_login_secret(name: str, p: int, q: int, g: int) -> tuple[int, int]:
    """Choose x_M in Z_q and return (secret x_M, public X_M = g^x_M mod p)."""
    x_M = random_exponent(q)
    return x_M, pow(g, x_M, p)


# ---------------------------------------------------------------- interactive

def make_commitment(p: int, q: int, g: int) -> tuple[int, int]:
    """Member, step 1: fresh k and R = g^k mod p. Keep k secret, send R."""
    k = random_exponent(q)
    return k, pow(g, k, p)


def make_challenge() -> int:
    """Server, step 2: a random 128-bit challenge e."""
    return secrets.randbits(CHALLENGE_BITS)


def make_interactive_response(x_M: int, k: int, challenge: int, q: int) -> int:
    """Member, step 3: z = k + e*x_M mod q."""
    return (k + challenge * x_M) % q


def verify_interactive_login(R: int, z: int, e: int, X_M: int, p: int, q: int, g: int) -> bool:
    """Server: check the group elements and g^z == R * X_M^e mod p."""
    if not (is_group_element(R, p, q) and is_group_element(X_M, p, q)):
        return False
    if not (isinstance(z, int) and 0 <= z < q):
        return False
    return pow(g, z, p) == R * pow(X_M, e, p) % p


# ---------------------------------------------------------------- non-interactive

def make_nonce() -> int:
    """Server: a fresh random 128-bit value N."""
    return secrets.randbits(CHALLENGE_BITS)


def login_challenge(name: str, X_M: int, R: int, N: int, q: int) -> int:
    """e = H("login", name, X_M, R, N). GROUP enters through H."""
    return H("login", name, X_M, R, N, q=q)


def make_noninteractive_response(name: str, x_M: int, X_M: int, N: int,
                                 p: int, q: int, g: int) -> tuple[int, int]:
    """Member: fresh k, R = g^k, e = H(...), z = k + e*x_M mod q. Returns (R, z)."""
    k, R = make_commitment(p, q, g)
    e = login_challenge(name, X_M, R, N, q)
    return R, (k + e * x_M) % q


def verify_noninteractive_login(name: str, R: int, z: int, X_M: int, N: int,
                                p: int, q: int, g: int) -> tuple[bool, int]:
    """Server: recompute e and check g^z == R * X_M^e. Returns (ok, e).
    The caller must also make sure N was issued by it and is used only once."""
    if not (is_group_element(R, p, q) and is_group_element(X_M, p, q)):
        return False, 0
    if not (isinstance(z, int) and 0 <= z < q):
        return False, 0
    e = login_challenge(name, X_M, R, N, q)
    return pow(g, z, p) == R * pow(X_M, e, p) % p, e