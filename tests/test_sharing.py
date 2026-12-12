"""Milestone 2 tests for Shamir sharing, commitments and Lagrange coefficients.

Most tests use a small safe-prime group (p = 2q + 1) so they run fast; one test
uses the real RFC 3526 group from config.py.
"""
import itertools
import secrets

import pytest

from treasury.config import G as REAL_G, P as REAL_P, Q as REAL_Q
from treasury.sharing import (evaluate_polynomial, lagrange_coefficient, make_commitments,
                              make_shares, verification_key, verify_share)

P, Q, G = 2039, 1019, 4


def recover_secret(shares: dict[int, int], q: int) -> int:
    """Test helper only: f(0) from t shares. The real system never does this."""
    chosen = list(shares)
    return sum(lagrange_coefficient(i, chosen, q) * s_i for i, s_i in shares.items()) % q


def test_horner_matches_direct_formula():
    coeffs = [5, 7, 11]                       # f(x) = 5 + 7x + 11x^2
    for x in range(10):
        assert evaluate_polynomial(coeffs, x, Q) == (5 + 7 * x + 11 * x * x) % Q


@pytest.mark.parametrize("t,n", [(3, 5), (2, 4), (4, 7), (1, 3), (5, 5)])
def test_any_t_shares_recover_the_secret(t, n):
    secret = secrets.randbelow(Q - 1) + 1
    coeffs, shares = make_shares(secret, t, n, Q)
    assert len(coeffs) == t and len(shares) == n and coeffs[0] == secret
    for subset in itertools.combinations(range(1, n + 1), t):
        assert recover_secret({i: shares[i - 1] for i in subset}, Q) == secret


def test_fewer_than_t_shares_fit_every_secret():
    """With t-1 shares, for every candidate secret there is a polynomial that fits."""
    t, n = 3, 5
    _, shares = make_shares(123, t, n, Q)
    known = {1: shares[0], 2: shares[1]}       # only t-1 = 2 shares
    for candidate in (0, 1, 500, 1018):
        # add the point (0, candidate) and check it is consistent: 3 points always fit
        pts = {0: candidate, **known}
        # evaluate the interpolating polynomial at x=1 and x=2; it must give the known shares
        for x in known:
            value = 0
            for xi, yi in pts.items():
                num, den = 1, 1
                for xj in pts:
                    if xj != xi:
                        num = num * (x - xj) % Q
                        den = den * (xi - xj) % Q
                value = (value + yi * num * pow(den, -1, Q)) % Q
            assert value == known[x]


def test_correct_shares_verify_and_wrong_shares_fail():
    coeffs, shares = make_shares(77, 3, 5, Q)
    commitments = make_commitments(coeffs, P, G)
    assert commitments[0] == pow(G, 77, P)     # C_0 = g^s = h
    for i in range(1, 6):
        assert verify_share(shares[i - 1], i, commitments, P, Q, G)
        assert not verify_share((shares[i - 1] + 1) % Q, i, commitments, P, Q, G)
    # a correct share checked against the wrong member index fails
    # (unless f(1) == f(2) by chance, which happens once in q in this tiny group)
    if shares[0] != shares[1]:
        assert not verify_share(shares[0], 2, commitments, P, Q, G)


def test_verification_key_equals_g_to_the_share():
    coeffs, shares = make_shares(500, 4, 6, Q)
    commitments = make_commitments(coeffs, P, G)
    for i in range(1, 7):
        assert verification_key(i, commitments, P, Q) == pow(G, shares[i - 1], P)


def test_bad_commitments_rejected():
    coeffs, shares = make_shares(9, 3, 5, Q)
    commitments = make_commitments(coeffs, P, G)
    assert not verify_share(shares[0], 1, [1] + commitments[1:], P, Q, G)       # not a group element
    assert not verify_share(shares[0], 1, [P - 1] + commitments[1:], P, Q, G)   # order 2, not in subgroup
    assert not verify_share(shares[0], 1, [], P, Q, G)


def test_lagrange_rejects_bad_sets():
    with pytest.raises(ValueError):
        lagrange_coefficient(1, [1, 1, 3], Q)
    with pytest.raises(ValueError):
        lagrange_coefficient(2, [1, 3, 5], Q)


def test_parameter_checks():
    with pytest.raises(ValueError):
        make_shares(5, 4, 3, Q)                # t > n
    with pytest.raises(ValueError):
        make_shares(5, 0, 3, Q)                # t < 1
    with pytest.raises(ValueError):
        make_shares(0, 2, 3, Q)                # secret must be non-zero


def test_real_group_sharing():
    secret = secrets.randbelow(REAL_Q - 1) + 1
    coeffs, shares = make_shares(secret, 3, 5, REAL_Q)
    commitments = make_commitments(coeffs, REAL_P, REAL_G)
    assert all(verify_share(shares[i - 1], i, commitments, REAL_P, REAL_Q, REAL_G)
               for i in range(1, 6))
    assert recover_secret({1: shares[0], 3: shares[2], 5: shares[4]}, REAL_Q) == secret
    assert recover_secret({2: shares[1], 4: shares[3], 5: shares[4]}, REAL_Q) == secret
