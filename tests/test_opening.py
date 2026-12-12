"""Milestone 2 tests for decryption shares, Chaum-Pedersen proofs and combination.

These tests use the real RFC 3526 group. In a tiny test group (q = 1019) the
proof challenge e is 0 about once in 1019 runs, and with e = 0 a cheater's proof
passes (z = w checks nothing), which made the cheating tests fail at random.
With the real q (2047 bits) that chance is about 2^-2047.
"""
import secrets

import pytest

from treasury.config import G as REAL_G, P as REAL_P, Q as REAL_Q
from treasury.opening import (combine_decryption_shares, make_decryption_share, select_shares,
                              verify_decryption_share)
from treasury.sharing import make_commitments, make_shares

P, Q, G = REAL_P, REAL_Q, REAL_G


def setup(t=3, n=5, p=P, q=Q, g=G):
    s = secrets.randbelow(q - 1) + 1
    coeffs, shares = make_shares(s, t, n, q)
    commitments = make_commitments(coeffs, p, g)
    h = commitments[0]
    del coeffs                                  # like the founder: keep only public values
    return s, shares, commitments, h


def encrypt(M, h, p=P, q=Q, g=G):
    r = secrets.randbelow(q - 1) + 1
    return pow(g, r, p), M * pow(h, r, p) % p


def all_dec_shares(shares, commitments, c1, p=P, q=Q, g=G):
    return [make_decryption_share(shares[i - 1], i, c1, p, q, g, commitments)
            for i in range(1, len(shares) + 1)]


def cheating_share(shares, commitments, c1, i, p=P, q=Q, g=G):
    """A5 as in the handout: member i sends d_i * g instead of d_i."""
    honest = make_decryption_share(shares[i - 1], i, c1, p, q, g, commitments)
    return dict(honest, d=honest["d"] * g % p)


def wrong_exponent_share(shares, commitments, c1, i, p=P, q=Q, g=G):
    """A smarter cheater: a wrong exponent with a proof made for that wrong value."""
    return make_decryption_share((shares[i - 1] + 1) % q, i, c1, p, q, g, commitments)


def test_honest_shares_verify():
    _, shares, commitments, h = setup()
    c1, _ = encrypt(pow(G, 7, P), h)
    for d in all_dec_shares(shares, commitments, c1):
        assert verify_decryption_share(d, c1, commitments, P, Q, G) == (True, "proof OK")


@pytest.mark.parametrize("subset", [[1, 3, 5], [2, 4, 5], [1, 2, 3], [3, 4, 5]])
def test_any_three_open_the_same_message(subset):
    s, shares, commitments, h = setup()
    M = pow(G, secrets.randbelow(Q), P)
    c1, c2 = encrypt(M, h)
    ds = [d for d in all_dec_shares(shares, commitments, c1) if d["index"] in subset]
    D = combine_decryption_shares(ds, P, Q)
    assert D == pow(c1, s, P)
    assert c2 * pow(D, -1, P) % P == M


def test_two_members_cannot_open():
    s, shares, commitments, h = setup()
    c1, _ = encrypt(pow(G, 9, P), h)
    ds = all_dec_shares(shares, commitments, c1)[:2]
    with pytest.raises(ValueError):
        select_shares(ds, c1, commitments, 3, P, Q, G)
    assert combine_decryption_shares(ds, P, Q) != pow(c1, s, P)


def test_cheater_rejected_and_replaced():
    """A5 secure mode: M3 sends d_3*g, the server rejects it and uses M4 instead."""
    s, shares, commitments, h = setup()
    c1, _ = encrypt(pow(G, 3, P), h)
    honest = all_dec_shares(shares, commitments, c1)
    offered = [honest[0], honest[1], cheating_share(shares, commitments, c1, 3), honest[3]]
    for cheat in (offered[2], wrong_exponent_share(shares, commitments, c1, 3)):
        ok, reason = verify_decryption_share(cheat, c1, commitments, P, Q, G)
        assert not ok and "proof FAILED" in reason
    chosen = select_shares(offered, c1, commitments, 3, P, Q, G)
    assert [d["index"] for d in chosen] == [1, 2, 4]
    assert combine_decryption_shares(chosen, P, Q) == pow(c1, s, P)


def test_weak_mode_accepts_cheater_and_gets_wrong_result():
    """A5 weak mode (--weak no-proof): the cheater's share is used and D is wrong."""
    s, shares, commitments, h = setup()
    c1, _ = encrypt(pow(G, 3, P), h)
    honest = all_dec_shares(shares, commitments, c1)
    offered = [honest[0], honest[1], cheating_share(shares, commitments, c1, 3)]
    chosen = select_shares(offered, c1, commitments, 3, P, Q, G, check_proofs=False)
    assert combine_decryption_shares(chosen, P, Q) != pow(c1, s, P)


def test_missing_proof_and_tampering_rejected():
    _, shares, commitments, h = setup()
    c1, _ = encrypt(pow(G, 5, P), h)
    d = make_decryption_share(shares[0], 1, c1, P, Q, G, commitments)
    assert not verify_decryption_share({"index": 1, "d": d["d"]}, c1, commitments, P, Q, G)[0]
    assert not verify_decryption_share(dict(d, d=d["d"] * G % P), c1, commitments, P, Q, G)[0]
    assert not verify_decryption_share(dict(d, z=(d["z"] + 1) % Q), c1, commitments, P, Q, G)[0]
    assert not verify_decryption_share(dict(d, index=2), c1, commitments, P, Q, G)[0]
    assert not verify_decryption_share(d, c1 * G % P, commitments, P, Q, G)[0]   # other ciphertext
    assert not verify_decryption_share(dict(d, d=P - 1), c1, commitments, P, Q, G)[0]


def test_duplicate_member_counts_once():
    _, shares, commitments, h = setup()
    c1, _ = encrypt(pow(G, 5, P), h)
    d1 = make_decryption_share(shares[0], 1, c1, P, Q, G, commitments)
    d1_again = make_decryption_share(shares[0], 1, c1, P, Q, G, commitments)
    d2 = make_decryption_share(shares[1], 2, c1, P, Q, G, commitments)
    with pytest.raises(ValueError):
        select_shares([d1, d1_again, d2], c1, commitments, 3, P, Q, G)


@pytest.mark.parametrize("t,n,subset", [(2, 4, [1, 4]), (4, 7, [2, 3, 6, 7])])
def test_other_thresholds(t, n, subset):
    s, shares, commitments, h = setup(t, n)
    M = pow(G, 11, P)
    c1, c2 = encrypt(M, h)
    ds = [d for d in all_dec_shares(shares, commitments, c1) if d["index"] in subset]
    chosen = select_shares(ds, c1, commitments, t, P, Q, G)
    assert c2 * pow(combine_decryption_shares(chosen, P, Q), -1, P) % P == M


def test_real_group_threshold_decryption():
    s, shares, commitments, h = setup(3, 5, REAL_P, REAL_Q, REAL_G)
    M = pow(REAL_G, 3, REAL_P)
    c1, c2 = encrypt(M, h, REAL_P, REAL_Q, REAL_G)
    ds = [make_decryption_share(shares[i - 1], i, c1, REAL_P, REAL_Q, REAL_G, commitments)
          for i in (2, 4, 5)]
    chosen = select_shares(ds, c1, commitments, 3, REAL_P, REAL_Q, REAL_G)
    D = combine_decryption_shares(chosen, REAL_P, REAL_Q)
    assert c2 * pow(D, -1, REAL_P) % REAL_P == M
