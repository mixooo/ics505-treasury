"""Milestone 3: the private vote as signed requests over the secure channel.

Server operations (registered with @op in server.py):
    propose-vote {amount, reason}        opens a vote with a new unique number
    ballot       {vote, c1, c2, ballot_sig}   one encrypted ballot per member
    close-vote   {vote}                  multiplies the ballots into (C1, C2)
    vote-status  {vote}                  status and, when finished, the result
    get-commitments {}                   the founder-signed C_j, for every member

The server never decrypts a single ballot. Closing a vote only produces the
encrypted total (C1, C2).

Bonus attack A7 (--weak unsigned-ballots): ballots carry no signature at all,
so Mallory's proxy can multiply c_2 by g and add a yes vote without decrypting
anything. In the secure version the ballot signature fails.

What this module needs from Milestone 2
---------------------------------------
1. The founder publishes runtime/public/commitments.json (save_commitments
   below writes it): t, n and C_0..C_{t-1}, signed by the founder. h = C_0.
2. To decrypt the total, take C1 from encrypted_total(server, vote), collect t
   valid decryption shares for it, combine them to D = C1^s and call
   finish_vote(server, vote, D, log). Do this while holding server.lock
   (an @op handler already holds it).
"""
import json

from .config import G, GROUP, P, PUBLIC_DIR, Q
from .keys import program_dir, sign_json, verify_json
from .login import is_group_element
from .voting import (encrypt_vote, find_total, multiply_ballots, remove_mask, sign_ballot,
                     verify_ballot, vote_passes)


def short(value: int) -> str:
    return format(value, "x")[:8]


# ---------------------------------------------------------------- treasury key h

def commitments_transcript(t: int, n: int, commitments: list[str]) -> list:
    return ["commitments", GROUP, t, n, commitments]


def save_commitments(founder_key, t: int, n: int, commitments: list[int]) -> None:
    """Founder side: publish the signed public commitments C_j = g^a_j."""
    values = [format(C, "x") for C in commitments]
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    (PUBLIC_DIR / "commitments.json").write_text(json.dumps({
        "t": t, "n": n, "commitments": values,
        "sig": sign_json(founder_key, commitments_transcript(t, n, values))}, indent=2),
        encoding="utf-8")


def load_treasury_key(founder_public_key, path=None) -> tuple[int, int, int]:
    """Return (h, t, n) after checking the founder's signature.

    path is the member's own copy; by default the file the founder uploaded."""
    path = path or PUBLIC_DIR / "commitments.json"
    if not path.exists():
        raise ValueError("no treasury key yet: the founder has not published the commitments")
    data = json.loads(path.read_text(encoding="utf-8"))
    t, n, values = data["t"], data["n"], data["commitments"]
    if not verify_json(founder_public_key, commitments_transcript(t, n, values), data["sig"]):
        raise ValueError("founder signature on the commitments is invalid")
    h = int(values[0], 16)
    if len(values) != t or not is_group_element(h, P, Q):
        raise ValueError("the commitments are malformed")
    return h, t, n


# ---------------------------------------------------------------- server state

def _votes_file(server):
    return program_dir(server.name) / "votes.json"


def load_votes(server) -> dict:
    path = _votes_file(server)
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def save_votes(server, votes: dict) -> None:
    _votes_file(server).write_text(json.dumps(votes, indent=2), encoding="utf-8")


def get_vote(votes: dict, number, status: str | None = None) -> dict:
    if not isinstance(number, int) or isinstance(number, bool) or str(number) not in votes:
        raise ValueError(f"no vote #{number}")
    vote = votes[str(number)]
    if status and vote["status"] != status:
        raise ValueError(f"vote #{number} is {vote['status']}, not {status}")
    return vote


# ---------------------------------------------------------------- server operations
# The server calls these with server.lock held; ValueError refuses the request.

def handle_get_commitments(server, member, body, log):
    path = PUBLIC_DIR / "commitments.json"
    load_treasury_key(server.founder_public_key)          # never hand out an invalid file
    log.info("sent the founder-signed commitments to %s", member)
    return {"ok": True, "commitments": json.loads(path.read_text(encoding="utf-8"))}


def handle_propose(server, member, body, log):
    amount, reason = body.get("amount"), body.get("reason")
    if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0:
        raise ValueError("amount must be a positive integer")
    if not isinstance(reason, str):
        raise ValueError("reason must be text")
    _, t, n = load_treasury_key(server.founder_public_key)
    votes = load_votes(server)
    number = len(votes) + 1                       # votes are never deleted: always unique
    votes[str(number)] = {"number": number, "proposer": member, "amount": amount,
                          "reason": reason, "t": t, "n": n, "status": "open", "ballots": {}}
    save_votes(server, votes)
    log.info("vote #%d opened by %s: spend %d for %s (passes with %d yes)",
             number, member, amount, reason, t)
    return {"ok": True, "vote": number}


def handle_ballot(server, member, body, log):
    votes = load_votes(server)
    vote = get_vote(votes, body.get("vote"), "open")
    number = vote["number"]
    if member in vote["ballots"]:
        raise ValueError(f"{member} already voted in vote #{number}")
    c1, c2 = int(body["c1"], 16), int(body["c2"], 16)
    if "unsigned-ballots" in server.weak:
        if not (is_group_element(c1, P, Q) and is_group_element(c2, P, Q)):
            raise ValueError("ballot ciphertext is invalid")
        verdict = "signature NOT CHECKED (--weak unsigned-ballots)"
    else:
        if not isinstance(body.get("ballot_sig"), str) or not verify_ballot(
                server.member_public_key(member), GROUP, member, number, c1, c2,
                body["ballot_sig"], set(vote["ballots"]), P, Q):
            raise ValueError("ballot signature or ciphertext is invalid")
        verdict = "signature OK"
    vote["ballots"][member] = {"c1": body["c1"], "c2": body["c2"], "sig": body.get("ballot_sig")}
    count = len(vote["ballots"])
    log.info("ballot from %s in vote #%d: c1=%s c2=%s %s (%d of %d); "
             "the vote itself stays encrypted", member, number, short(c1), short(c2),
             verdict, count, vote["n"])
    if count == vote["n"]:
        _close(vote, log)
    save_votes(server, votes)
    return {"ok": True, "ballots": count, "status": vote["status"]}


def handle_close(server, member, body, log):
    votes = load_votes(server)
    vote = get_vote(votes, body.get("vote"), "open")
    # The total of a single ballot would reveal that member's vote.
    if len(vote["ballots"]) < max(2, vote["t"]):
        raise ValueError(f"need at least {max(2, vote['t'])} ballots before closing")
    _close(vote, log)
    save_votes(server, votes)
    return {"ok": True, "status": vote["status"]}


def handle_status(server, member, body, log):
    vote = get_vote(load_votes(server), body.get("vote"))
    return {"ok": True, "vote": vote["number"], "amount": vote["amount"],
            "reason": vote["reason"], "status": vote["status"],
            "voted": sorted(vote["ballots"]), "yes": vote.get("yes")}


def _close(vote: dict, log) -> None:
    C1, C2 = multiply_ballots([(int(b["c1"], 16), int(b["c2"], 16))
                               for b in vote["ballots"].values()], P)
    vote.update(status="closed", C1=format(C1, "x"), C2=format(C2, "x"))
    log.info("vote #%d closed with %d ballots: C1=%s C2=%s (encrypted total); "
             "waiting for %d decryption shares", vote["number"], len(vote["ballots"]),
             short(C1), short(C2), vote["t"])


def check_unsigned_ballot(request: dict, last_sequence: int) -> tuple[bool, str]:
    """A7 weak mode only: a ballot request is accepted without any signature."""
    seq = request["seq"]
    if not isinstance(request["body"], dict) or not isinstance(seq, int) or isinstance(seq, bool):
        return False, "malformed request"
    if seq <= last_sequence:
        return False, f"seq {seq} is not larger than last seq {last_sequence} (replay)"
    return True, "NO signature (--weak unsigned-ballots)"


def log_ballot_signature(server, member: str, body, log) -> None:
    """A ballot request was rejected: show whether the ballot's own signature holds."""
    try:
        number, c1, c2 = body["vote"], int(body["c1"], 16), int(body["c2"], 16)
        ok = verify_ballot(server.member_public_key(member), GROUP, member, number, c1, c2,
                           body["ballot_sig"], set(), P, Q)
    except (KeyError, TypeError, ValueError):
        ok, c1, c2, number = False, 0, 0, "?"
    log.info("ballot from %s in vote #%s: c1=%s c2=%s ballot signature %s, ballot rejected",
             member, number, short(c1), short(c2), "OK" if ok else "FAILED")


def register_operations(op) -> None:
    """Called by server.py with its @op decorator."""
    op("propose-vote")(handle_propose)
    op("ballot")(handle_ballot)
    op("close-vote")(handle_close)
    op("vote-status")(handle_status)
    op("get-commitments")(handle_get_commitments)


# ---------------------------------------------------------------- Milestone 2 hook

def encrypted_total(server, number: int) -> tuple[int, int]:
    """(C1, C2) of a closed vote; members make decryption shares for C1."""
    vote = get_vote(load_votes(server), number, "closed")
    return int(vote["C1"], 16), int(vote["C2"], 16)


def finish_vote(server, number: int, D: int, log) -> dict:
    """Use the combined decryption D = C1^s to find the number of yes votes.

    If D is wrong (a bad share), no total fits: ValueError is raised and the
    vote stays closed, so it can be decrypted again with other shares.
    """
    votes = load_votes(server)
    vote = get_vote(votes, number, "closed")
    g_T = remove_mask(int(vote["C2"], 16), D, P)
    T = find_total(g_T, vote["n"], P, G)              # try 0, 1, ..., n
    if T is None:
        log.info("vote #%d: decrypted value %s matches no total, a share was wrong",
                 number, short(g_T))
        raise ValueError(f"vote #{number} did not decrypt to a valid total")
    passed = vote_passes(T, vote["t"])
    vote.update(status="passed" if passed else "rejected", yes=T)
    save_votes(server, votes)
    log.info("vote #%d result: g^T=%s -> T=%d yes of %d ballots: spend %d for %s %s",
             number, short(g_T), T, len(vote["ballots"]), vote["amount"], vote["reason"],
             "PASSES" if passed else "is REJECTED")
    return {"yes": T, "passed": passed}


# ---------------------------------------------------------------- member side

def fetch_commitments(member):
    """Get the signed commitments from the server (once per connection), check the
    founder's signature and keep a copy in this member's own folder."""
    path = program_dir(member.name) / f"{member.name}.commitments.json"
    if getattr(member, "commitments_from", None) is not member.conn:
        reply = member.send_request("get-commitments", {})
        if not reply.get("ok"):
            raise ValueError(reply.get("error", "the server sent no commitments"))
        path.write_text(json.dumps(reply["commitments"], indent=2), encoding="utf-8")
        h, t, n = load_treasury_key(member.founder_public_key, path)
        member.log.info("commitments from the server: founder signature OK, h=C_0=%s t=%d n=%d",
                        short(h), t, n)
        member.commitments_from = member.conn
    return path


def make_ballot(private_key, founder_public_key, name: str, number: int, vote: int,
                commitments_file=None) -> dict:
    """Encrypt the vote under h and sign the ballot; the body of a ballot request."""
    h, _, _ = load_treasury_key(founder_public_key, commitments_file)
    c1, c2 = encrypt_vote(vote, h, P, Q, G)
    return {"vote": number, "c1": format(c1, "x"), "c2": format(c2, "x"),
            "ballot_sig": sign_ballot(private_key, GROUP, name, number, c1, c2)}


MEMBER_COMMANDS = "propose <amount> <reason> | vote <number> yes|no | close <number> | status <number>"


def run_vote_command(member, words: list[str]) -> bool:
    """Handle one typed vote command; return False if it is not one of ours."""
    cmd, args = words[0].lower(), words[1:]
    if cmd not in ("propose", "vote", "close", "status") or not args or not args[0].isdigit():
        return False
    number = int(args[0])
    if cmd == "propose" and len(args) >= 2:
        member.send_request("propose-vote", {"amount": number, "reason": " ".join(args[1:])})
    elif cmd == "vote" and len(args) == 2 and args[1].lower() in ("yes", "no"):
        try:
            ballot = make_ballot(member.key, member.founder_public_key, member.name, number,
                                 1 if args[1].lower() == "yes" else 0,
                                 fetch_commitments(member))
        except ValueError as exc:
            member.log.info("cannot vote: %s", exc)
            return True
        member.log.info("ballot for vote #%d: c1=%s c2=%s (vote encrypted under h)",
                        number, ballot["c1"][:8], ballot["c2"][:8])
        if "unsigned-ballots" in member.weak:
            ballot["ballot_sig"] = None
            seq = member.next_seq()
            reply = member.call({"type": "request", "op": "ballot", "seq": seq,
                                 "body": ballot, "sig": ""})
            member.log.info("ballot sent with NO signature (--weak unsigned-ballots), seq %d: "
                            "server says %s", seq, reply)
        else:
            member.send_request("ballot", ballot)
    elif cmd == "close" and len(args) == 1:
        member.send_request("close-vote", {"vote": number})
    elif cmd == "status" and len(args) == 1:
        member.send_request("vote-status", {"vote": number})
    else:
        return False
    return True
