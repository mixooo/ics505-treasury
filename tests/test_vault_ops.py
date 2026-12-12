"""Milestone 2 over the server's request operations: vault opening, A5, complaints."""
import json
import logging
import secrets

import pytest

from treasury import certificates, keys, vault as vault_module, vault_ops, vote_ops
from treasury import server as server_module
from treasury.config import G, P, Q
from treasury.opening import make_decryption_share
from treasury.sharing import make_commitments, make_shares
from treasury.vault import create_vault, save_vault

LOG = logging.getLogger("test")
TREASURE = b"test treasure\nline 2\n"


@pytest.fixture
def world(tmp_path, monkeypatch):
    for module in (keys, certificates, vote_ops, vault_ops, vault_module, server_module):
        if hasattr(module, "DATA_DIR"):
            monkeypatch.setattr(module, "DATA_DIR", tmp_path / "data")
        if hasattr(module, "PUBLIC_DIR"):
            monkeypatch.setattr(module, "PUBLIC_DIR", tmp_path / "public")
    founder = keys.generate_private_key()
    keys.save_public_key(founder.public_key(), tmp_path / "public" / "founder.pub")
    for name in ["server", "M1", "M2", "M3", "M4", "M5"]:
        key = keys.generate_private_key()
        keys.save_private_key(key, keys.program_dir(name) / f"{name}.key")
        certificates.save_certificate(certificates.create_certificate(
            founder, name, keys.public_key_to_pem(key.public_key()), "2099-12-31"))
    coeffs, shares = make_shares(secrets.randbelow(Q - 1) + 1, 3, 5, Q)
    commitments = make_commitments(coeffs, P, G)
    vote_ops.save_commitments(founder, 3, 5, commitments)
    vault = create_vault(TREASURE, commitments[0], P, Q, G)
    save_vault(vault, tmp_path / "public" / "vault.json")
    return {"shares": shares, "commitments": commitments, "c1": int(vault["c1"], 16),
            "founder": founder}


def body_for(world, i, cheat=False, proof=True):
    d = make_decryption_share(world["shares"][i - 1], i, world["c1"], P, Q, G, world["commitments"])
    if cheat:
        d["d"] = d["d"] * G % P                   # A5: d_i * g instead of d_i
    fields = ("d", "T1", "T2", "z") if proof else ("d",)
    return {"target": "vault", "index": i, **{k: format(d[k], "x") for k in fields}}


def server(weak=(), request_open=True):
    srv = server_module.TreasuryServer("server", 5, set(weak), LOG)
    if request_open:
        vault_ops.handle_open_request(srv, "M1", {}, LOG)
    return srv


def test_three_members_open_the_vault_twice(world):
    srv = server()
    assert vault_ops.handle_dec_share(srv, "M1", body_for(world, 1), LOG)["accepted"] == 1
    assert vault_ops.handle_dec_share(srv, "M3", body_for(world, 3), LOG)["accepted"] == 2
    assert vault_ops.handle_dec_share(srv, "M5", body_for(world, 5), LOG)["opened"]
    opened = keys.program_dir("server") / "vault_opened.txt"
    assert opened.read_bytes() == TREASURE
    opened.unlink()
    vault_ops.handle_open_request(srv, "M2", {}, LOG)
    for m in (2, 4):
        vault_ops.handle_dec_share(srv, f"M{m}", body_for(world, m), LOG)
    assert vault_ops.handle_dec_share(srv, "M5", body_for(world, 5), LOG)["opened"]
    assert opened.read_bytes() == TREASURE


def test_A5_secure_rejects_cheater_and_continues(world):
    srv = server()
    vault_ops.handle_dec_share(srv, "M1", body_for(world, 1), LOG)
    vault_ops.handle_dec_share(srv, "M2", body_for(world, 2), LOG)
    with pytest.raises(ValueError, match="proof FAILED"):
        vault_ops.handle_dec_share(srv, "M3", body_for(world, 3, cheat=True), LOG)
    assert vault_ops.handle_dec_share(srv, "M4", body_for(world, 4), LOG)["opened"]


def test_A5_weak_mode_lets_cheater_break_the_opening(world):
    srv = server(weak={"no-proof"})
    vault_ops.handle_dec_share(srv, "M1", body_for(world, 1, proof=False), LOG)
    vault_ops.handle_dec_share(srv, "M2", body_for(world, 2, proof=False), LOG)
    assert vault_ops.handle_dec_share(srv, "M3", body_for(world, 3, cheat=True, proof=False),
                                      LOG) == {"ok": True, "opened": False}


def test_shares_need_an_open_request(world):
    srv = server(request_open=False)
    with pytest.raises(ValueError, match="open-request"):
        vault_ops.handle_dec_share(srv, "M1", body_for(world, 1), LOG)


def test_duplicate_wrong_index_and_missing_proof_rejected(world):
    srv = server()
    vault_ops.handle_dec_share(srv, "M1", body_for(world, 1), LOG)
    with pytest.raises(ValueError, match="already"):
        vault_ops.handle_dec_share(srv, "M1", body_for(world, 1), LOG)
    with pytest.raises(ValueError, match="index"):
        vault_ops.handle_dec_share(srv, "M2", body_for(world, 3), LOG)
    with pytest.raises(ValueError, match="missing decryption proof"):
        vault_ops.handle_dec_share(srv, "M2", body_for(world, 2, proof=False), LOG)


def test_complaint_is_recorded(world):
    srv = server()
    vault_ops.handle_complaint(srv, "M2", {"index": 2, "reason": "bad share"}, LOG)
    state = json.loads((keys.program_dir("server") / "decshares.json").read_text())
    assert state["complaints"] == [{"member": "M2", "reason": "bad share"}]
    with pytest.raises(ValueError):
        vault_ops.handle_complaint(srv, "M2", {"index": 3, "reason": "not mine"}, LOG)


def test_secure_restart_drops_unchecked_weak_shares(world):
    weak = server(weak={"no-proof"})
    vault_ops.handle_dec_share(weak, "M3", body_for(world, 3, cheat=True, proof=False), LOG)
    secure = server()
    vault_ops.handle_dec_share(secure, "M1", body_for(world, 1), LOG)
    vault_ops.handle_dec_share(secure, "M2", body_for(world, 2), LOG)
    assert vault_ops.handle_dec_share(secure, "M4", body_for(world, 4), LOG)["opened"]
