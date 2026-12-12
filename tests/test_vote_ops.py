"""Milestone 3 over the server's request operations, with a test treasury key."""
import logging
import socket
import threading
from types import SimpleNamespace

import pytest

from treasury import certificates, channel, keys, member as member_module, server as server_module
from treasury import mallory, vote_ops
from treasury.config import G, GROUP, P
from treasury.requests import sign_request

LOG = logging.getLogger("test")
S = 123456789                                     # test treasury secret


@pytest.fixture
def world(tmp_path, monkeypatch):
    """Keys, certificates and signed commitments for a server and M1..M5."""
    for module in (keys, certificates, vote_ops, server_module, member_module):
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
    vote_ops.save_commitments(founder, 3, 5, [pow(G, a, P) for a in (S, 5, 7)])
    return server_module.TreasuryServer("server", 5, set(), LOG), founder


def cast(server, name, number, vote):
    key = keys.load_private_key(keys.program_dir(name) / f"{name}.key")
    body = vote_ops.make_ballot(key, server.founder_public_key, name, number, vote)
    return vote_ops.handle_ballot(server, name, body, LOG)


def propose(server):
    return vote_ops.handle_propose(server, "M1", {"amount": 50, "reason": "pizza"}, LOG)["vote"]


@pytest.mark.parametrize("ballots, yes, passed", [([1, 1, 1, 0, 0], 3, True),
                                                  ([1, 1, 0, 0, 0], 2, False)])
def test_full_vote(world, ballots, yes, passed):
    server, _ = world
    number = propose(server)
    for i, v in enumerate(ballots, 1):
        reply = cast(server, f"M{i}", number, v)
    assert reply["status"] == "closed"            # closes by itself after the last ballot
    C1, _ = vote_ops.encrypted_total(server, number)
    assert vote_ops.finish_vote(server, number, pow(C1, S, P), LOG) == {"yes": yes, "passed": passed}


def test_vote_numbers_are_unique(world):
    assert [propose(world[0]), propose(world[0])] == [1, 2]


def test_second_ballot_refused(world):
    number = propose(world[0])
    cast(world[0], "M1", number, 1)
    with pytest.raises(ValueError, match="already voted"):
        cast(world[0], "M1", number, 0)


def test_ballot_signed_by_someone_else_or_for_another_vote_refused(world):
    server, _ = world
    first, second = propose(server), propose(server)
    key = keys.load_private_key(keys.program_dir("M1") / "M1.key")
    body = vote_ops.make_ballot(key, server.founder_public_key, "M1", first, 1)
    with pytest.raises(ValueError, match="invalid"):
        vote_ops.handle_ballot(server, "M2", body, LOG)
    with pytest.raises(ValueError, match="invalid"):
        vote_ops.handle_ballot(server, "M1", dict(body, vote=second), LOG)


def test_early_close_refused_and_closed_vote_takes_no_ballots(world):
    server, _ = world
    number = propose(server)
    cast(server, "M1", number, 1)
    with pytest.raises(ValueError, match="at least 3"):
        vote_ops.handle_close(server, "M1", {"vote": number}, LOG)
    cast(server, "M2", number, 1)
    cast(server, "M3", number, 1)
    vote_ops.handle_close(server, "M1", {"vote": number}, LOG)
    with pytest.raises(ValueError, match="closed"):
        cast(server, "M4", number, 1)


def test_wrong_decryption_can_be_retried(world):
    server, _ = world
    number = propose(server)
    for i in range(1, 6):
        cast(server, f"M{i}", number, 1)
    C1, _ = vote_ops.encrypted_total(server, number)
    with pytest.raises(ValueError, match="valid total"):
        vote_ops.finish_vote(server, number, pow(C1, S + 1, P), LOG)
    assert vote_ops.finish_vote(server, number, pow(C1, S, P), LOG)["yes"] == 5


def test_commitments_must_be_signed_by_the_founder(world):
    server, _ = world
    vote_ops.save_commitments(keys.generate_private_key(), 3, 5, [G, G, G])
    with pytest.raises(ValueError, match="signature"):
        propose(server)


def test_vote_over_the_secure_channel(world):
    """Real sockets: handshake, login, signed requests, typed member commands."""
    server, _ = world
    listener = socket.create_server(("127.0.0.1", 0))
    threads = []

    def accept():
        for _ in range(5):
            sock, address = listener.accept()
            thread = threading.Thread(target=server.handle_connection, args=(sock, address))
            thread.start()
            threads.append(thread)
    acceptor = threading.Thread(target=accept, daemon=True)
    acceptor.start()

    for i, choice in enumerate(["yes", "no", "yes", "yes", "no"], 1):
        m = member_module.Member(f"M{i}", set(), LOG)
        m.connect(*listener.getsockname())
        m.register_if_needed()
        assert m.login_interactive()
        if i == 1:
            m.run_command("propose 50 pizza")
        m.run_command(f"vote 1 {choice}")
        m.conn.close()
    acceptor.join(10)
    for thread in threads:
        thread.join(10)
    listener.close()

    C1, _ = vote_ops.encrypted_total(server, 1)
    assert vote_ops.finish_vote(server, 1, pow(C1, S, P), LOG) == {"yes": 3, "passed": True}
    ops = [e["op"] for e in server.ledger]
    assert ops.count("propose-vote") == 1 and ops.count("ballot") == 5
    # every member got the signed commitments from the server, over its own channel
    assert ops.count("get-commitments") == 5
    assert (keys.program_dir("M3") / "M3.commitments.json").exists()


# ---------------------------------------------------------------- bonus attack A7

def flip(body):
    """What Mallory's proxy does to a ballot: c2 * g, an extra yes vote."""
    args = SimpleNamespace(attack="A7", tamper=False)
    return mallory.tamper_message("member->server", {"type": "request", "op": "ballot",
                                                     "body": body}, args, LOG)["body"]


def a7_request(server, name, number, vote, signed):
    key = keys.load_private_key(keys.program_dir(name) / f"{name}.key")
    body = vote_ops.make_ballot(key, server.founder_public_key, name, number, vote)
    if signed:
        request = sign_request(key, GROUP, name, 1, "ballot", body)
    else:
        request = {"op": "ballot", "seq": 1, "body": dict(body, ballot_sig=None), "sig": ""}
    return dict(request, body=flip(request["body"]))


def test_a7_weak_gains_a_yes_vote(world):
    server, _ = world
    server.weak = {"unsigned-ballots"}
    number = propose(server)
    cast(server, "M1", number, 1)
    cast(server, "M2", number, 1)
    reply = server.on_request("M3", {"logged_in": True}, a7_request(server, "M3", number, 0, False))
    assert reply["ok"]
    cast(server, "M4", number, 0)
    cast(server, "M5", number, 0)
    C1, _ = vote_ops.encrypted_total(server, number)
    # only 2 members voted yes, but the total says 3 and the request passes
    assert vote_ops.finish_vote(server, number, pow(C1, S, P), LOG) == {"yes": 3, "passed": True}


def test_a7_secure_rejects_the_changed_ballot(world):
    server, _ = world
    number = propose(server)
    reply = server.on_request("M3", {"logged_in": True}, a7_request(server, "M3", number, 0, True))
    assert not reply["ok"]
    # even without the request signature, the ballot's own signature stops it
    key = keys.load_private_key(keys.program_dir("M3") / "M3.key")
    body = flip(vote_ops.make_ballot(key, server.founder_public_key, "M3", number, 0))
    with pytest.raises(ValueError, match="invalid"):
        vote_ops.handle_ballot(server, "M3", body, LOG)
    assert vote_ops.load_votes(server)[str(number)]["ballots"] == {}


def test_secure_server_refuses_an_unsigned_ballot(world):
    server, _ = world
    number = propose(server)
    request = a7_request(server, "M3", number, 0, False)
    assert not server.on_request("M3", {"logged_in": True}, request)["ok"]
