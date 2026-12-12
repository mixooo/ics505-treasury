"""Milestone 2 tests for the encrypted vault, using the real RFC 3526 group."""
import secrets

import pytest
from cryptography.exceptions import InvalidTag

from treasury.config import G, P, Q
from treasury.opening import combine_decryption_shares, make_decryption_share, select_shares
from treasury.sharing import make_commitments, make_shares
from treasury.vault import create_vault, open_vault, vault_c1

TREASURE = b"Club treasury: 1234 EGP. Bank PIN for the safe box: demo-only."


def setup(t=3, n=5):
    s = secrets.randbelow(Q - 1) + 1
    coeffs, shares = make_shares(s, t, n, Q)
    commitments = make_commitments(coeffs, P, G)
    del coeffs
    return shares, commitments


def open_with(vault, shares, commitments, members, t=3):
    c1 = vault_c1(vault, P, Q)
    ds = [make_decryption_share(shares[i - 1], i, c1, P, Q, G, commitments) for i in members]
    chosen = select_shares(ds, c1, commitments, t, P, Q, G)
    return open_vault(vault, combine_decryption_shares(chosen, P, Q), P)


def test_two_different_triples_open_the_same_file():
    shares, commitments = setup()
    vault = create_vault(TREASURE, commitments[0], P, Q, G)
    assert open_with(vault, shares, commitments, [1, 3, 5]) == TREASURE
    assert open_with(vault, shares, commitments, [2, 4, 5]) == TREASURE


def test_vault_record_has_no_plaintext():
    _, commitments = setup()
    vault = create_vault(TREASURE, commitments[0], P, Q, G)
    assert TREASURE.hex() not in str(vault) and b"treasury" not in str(vault).encode()


def test_two_members_cannot_open():
    shares, commitments = setup()
    vault = create_vault(TREASURE, commitments[0], P, Q, G)
    with pytest.raises(ValueError):
        open_with(vault, shares, commitments, [1, 2])


def test_wrong_D_or_tampered_vault_fails():
    shares, commitments = setup()
    vault = create_vault(TREASURE, commitments[0], P, Q, G)
    c1 = vault_c1(vault, P, Q)
    with pytest.raises(InvalidTag):
        open_vault(vault, pow(c1, 12345, P), P)
    tampered = dict(vault, ciphertext=format(int(vault["ciphertext"], 16) ^ 1, "x").zfill(len(vault["ciphertext"])))
    with pytest.raises(InvalidTag):
        open_with(tampered, shares, commitments, [1, 3, 5])


def test_other_threshold():
    shares, commitments = setup(t=4, n=7)
    vault = create_vault(TREASURE, commitments[0], P, Q, G)
    assert open_with(vault, shares, commitments, [2, 3, 6, 7], t=4) == TREASURE


def test_fresh_randomness_each_vault():
    _, commitments = setup()
    a = create_vault(TREASURE, commitments[0], P, Q, G)
    b = create_vault(TREASURE, commitments[0], P, Q, G)
    assert a["c1"] != b["c1"] and a["ciphertext"] != b["ciphertext"]
