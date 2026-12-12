"""Milestone 2: Shamir secret sharing with public (Feldman) commitments.

The founder picks the treasury secret s and a random polynomial of degree t-1
    f(x) = a_0 + a_1*x + ... + a_{t-1}*x^(t-1)  (mod q),   with a_0 = s.
Member Mi gets the share s_i = f(i). Any t shares determine f (and so s);
t-1 shares are consistent with every possible s, so they reveal nothing.

Commitments C_j = g^(a_j) mod p are public. C_0 = g^s = h is the treasury
public key. Anyone can compute member i's verification key
    Y_i = g^(s_i) = C_0 * C_1^i * C_2^(i^2) * ... (mod p)
because g^(f(i)) = prod_j g^(a_j * i^j) = prod_j C_j^(i^j).
A member checks g^(s_i) == Y_i to make sure the founder gave a correct share.

t and n are parameters: nothing here assumes t=3 or n=5.
"""
import secrets

from .login import is_group_element


def evaluate_polynomial(coefficients: list[int], x: int, q: int) -> int:
    """f(x) = a0 + a1*x + ... modulo q, using Horner's method.

    Horner: a0 + x*(a1 + x*(a2 + ...)), working from the highest coefficient down.
    """
    result = 0
    for a in reversed(coefficients):
        result = (result * x + a) % q
    return result


def make_shares(secret: int, t: int, n: int, q: int) -> tuple[list[int], list[int]]:
    """Random degree-(t-1) polynomial with f(0)=secret.

    Returns (coefficients, shares) where shares[i-1] = f(i) is member Mi's share.
    """
    if not (1 <= t <= n):
        raise ValueError("require 1 <= t <= n")
    if n >= q:
        raise ValueError("require n < q (member indices must be distinct and non-zero mod q)")
    if not (0 < secret < q):
        raise ValueError("secret must be in [1, q-1]")
    coefficients = [secret] + [secrets.randbelow(q) for _ in range(t - 1)]
    shares = [evaluate_polynomial(coefficients, i, q) for i in range(1, n + 1)]
    return coefficients, shares


def make_commitments(coefficients: list[int], p: int, g: int) -> list[int]:
    """Public commitments C_j = g^(a_j) mod p. C_0 is the treasury public key h."""
    return [pow(g, a, p) for a in coefficients]


def verification_key(member_index: int, commitments: list[int], p: int, q: int) -> int:
    """Y_i = prod_j C_j^(i^j) mod p  (= g^(s_i) when the share is correct)."""
    if member_index < 1:
        raise ValueError("member index must be 1 or more")
    Y = 1
    power = 1                                   # i^j mod q, starting at i^0 = 1
    for C in commitments:
        Y = Y * pow(C, power, p) % p
        power = power * member_index % q
    return Y


def verify_share(share: int, member_index: int, commitments: list[int], p: int, q: int, g: int) -> bool:
    """Member-side check: g^share == C0 * C1^i * C2^(i^2) * ... (mod p)."""
    if not isinstance(share, int) or not (0 <= share < q) or member_index < 1:
        return False
    if not commitments or not all(is_group_element(C, p, q) for C in commitments):
        return False
    return pow(g, share, p) == verification_key(member_index, commitments, p, q)


def lagrange_coefficient(i: int, selected_indices: list[int], q: int) -> int:
    """lambda_i = prod_{j in S, j != i} j / (j - i)  (mod q), the coefficient at x = 0.

    With these, f(0) = sum_i lambda_i * f(i) for any set S of t distinct indices.
    """
    if len(set(selected_indices)) != len(selected_indices):
        raise ValueError("selected member indices must be distinct")
    if i not in selected_indices:
        raise ValueError(f"member {i} is not in the selected set")
    numerator, denominator = 1, 1
    for j in selected_indices:
        if j != i:
            numerator = numerator * j % q
            denominator = denominator * (j - i) % q
    return numerator * pow(denominator, -1, q) % q
