"""Milestone 2: threshold opening as signed requests over the secure channel.

Server operations (registered with @op in server.py):
    complaint    {index, reason}        a member reports that its share is wrong
    open-request {}                     a member asks to open the vault (handout step 5)
    dec-target   {target}               c1 to decrypt: "vault" or a closed vote number
    dec-share    {target, index, d, T1, T2, z}
                                        one decryption share with its proof

Targets are "vault" (the encrypted treasure) or the number of a closed vote
(Milestone 3). Once t accepted shares from different members are in, the
server combines them to D = c1^s and opens the vault, or hands D to
vote_ops.finish_vote. s itself is never computed.

Attack A5 (mandatory): with --weak no-proof members send d_i without a proof
and the server accepts it unchecked, so M3 sending d_3 * g makes the opening
fail and nobody can tell who cheated. In secure mode M3's proof fails, its
share is rejected and any other honest member completes the opening.

Member commands:
    check-share         verify my share against the founder's commitments
                        (sends a signed complaint and refuses to take part if it fails)
    open-vault          ask to open the vault (signed request) and send my decryption share
    decrypt <vote>      send my decryption share for the encrypted total of a vote
    cheat-vault         A5 demo: send d_i * g instead of d_i for the vault
    cheat <vote>        the same for a vote
"""
import json

from cryptography.exceptions import InvalidTag

from .config import G, P, PUBLIC_DIR, Q
from .keys import program_dir
from .login import is_group_element
from .opening import combine_decryption_shares, make_decryption_share, verify_decryption_share
from .sharing import verification_key, verify_share
from .vault import load_vault, open_vault, vault_c1
from .vote_ops import encrypted_total, finish_vote, load_treasury_key


def short(value: int) -> str:
    return format(value, "x")[:8]


# ---------------------------------------------------------------- public commitments

def load_commitments(founder_public_key) -> tuple[list[int], int, int]:
    """(C_0..C_{t-1}, t, n) after checking the founder's signature (vote_ops does the check)."""
    _, t, n = load_treasury_key(founder_public_key)
    data = json.loads((PUBLIC_DIR / "commitments.json").read_text(encoding="utf-8"))
    commitments = [int(v, 16) for v in data["commitments"]]
    if not all(is_group_element(C, P, Q) for C in commitments):
        raise ValueError("a commitment is not a group element")
    return commitments, t, n


# ---------------------------------------------------------------- server state

def _state_file(server):
    return program_dir(server.name) / "decshares.json"


def _load_state(server) -> dict:
    path = _state_file(server)
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"complaints": [], "pending": {}}


def _save_state(server, state: dict) -> None:
    _state_file(server).write_text(json.dumps(state, indent=2), encoding="utf-8")


def _target_key(target) -> str:
    if target == "vault":
        return "vault"
    if isinstance(target, int) and not isinstance(target, bool) and target > 0:
        return f"vote-{target}"
    raise ValueError("target must be \"vault\" or a vote number")


def _target_c1(server, target) -> int:
    if target == "vault":
        return vault_c1(load_vault(PUBLIC_DIR / "vault.json"), P, Q)
    return encrypted_total(server, target)[0]


def _index_of(member: str) -> int:
    if not (member.startswith("M") and member[1:].isdigit()):
        raise ValueError(f"{member} is not a treasury member")
    return int(member[1:])


def _label(target) -> str:
    return "vault" if target == "vault" else f"vote #{target}"


PROOF_FIELDS = ("T1", "T2", "z")


def _to_ints(share: dict) -> dict:
    """Hex strings to ints; the proof fields are optional here (weak mode sends none)."""
    out = {"index": share["index"], "d": int(share["d"], 16)}
    out.update({k: int(share[k], 16) for k in PROOF_FIELDS if k in share})
    return out


# ---------------------------------------------------------------- server operations
# Called with server.lock held; ValueError refuses the request.

def handle_complaint(server, member, body, log):
    index, reason = body.get("index"), body.get("reason")
    if index != _index_of(member) or not isinstance(reason, str):
        raise ValueError("a complaint needs the member's own index and a reason")
    state = _load_state(server)
    state["complaints"].append({"member": member, "reason": reason})
    _save_state(server, state)
    log.info("COMPLAINT (signed) from %s: %s; the founder's setup must be checked", member, reason)
    return {"ok": True, "recorded": True}


def handle_open_request(server, member, body, log):
    state = _load_state(server)
    if state.get("open_requested_by"):
        log.info("%s asks to open the vault: an opening requested by %s is already running",
                 member, state["open_requested_by"])
    else:
        state["open_requested_by"] = member
        _save_state(server, state)
        log.info("OPEN REQUEST (signed) from %s: members may now send decryption shares for the vault",
                 member)
    return {"ok": True, "requested_by": state["open_requested_by"]}


def handle_target(server, member, body, log):
    target = body.get("target")
    _target_key(target)
    c1 = _target_c1(server, target)
    log.info("%s asked for c1 of %s: %s", member, target, short(c1))
    return {"ok": True, "target": target, "c1": format(c1, "x")}


def handle_dec_share(server, member, body, log):
    target = body.get("target")
    key = _target_key(target)
    index = _index_of(member)
    if body.get("index") != index:
        raise ValueError(f"{member} may only send the share of index {index}")
    try:
        share = _to_ints(body)
    except (KeyError, TypeError, ValueError):
        raise ValueError("decryption share is malformed")

    commitments, t, _ = load_commitments(server.founder_public_key)
    c1 = _target_c1(server, target)
    state = _load_state(server)
    if target == "vault" and not state.get("open_requested_by"):
        raise ValueError("nobody has asked to open the vault (send open-request first)")
    pending = state["pending"].setdefault(key, [])
    if "no-proof" not in server.weak:
        # shares left over from a weak-mode run were never checked: re-check them now
        kept = [s for s in pending
                if verify_decryption_share(_to_ints(s), c1, commitments, P, Q, G)[0]]
        for s in pending:
            if s not in kept:
                log.info("dropping unchecked share of M%s for %s left from a weak run",
                         s["index"], _label(target))
        pending[:] = kept
    if any(s["index"] == index for s in pending):
        raise ValueError(f"{member} already sent a decryption share for {target}")

    if "no-proof" in server.weak:
        if not is_group_element(share["d"], P, Q):
            raise ValueError("d is not a group element")
        log.info("decryption share from %s for %s: d=%s ACCEPTED WITHOUT ANY PROOF "
                 "(--weak no-proof)", member, _label(target), short(share["d"]))
    else:
        if not all(k in share for k in PROOF_FIELDS):
            log.info("decryption share from %s for %s: d=%s has NO proof, rejected",
                     member, _label(target), short(share["d"]))
            raise ValueError("decryption share REJECTED: missing decryption proof")
        ok, reason = verify_decryption_share(share, c1, commitments, P, Q, G)
        h_i = verification_key(index, commitments, P, Q)
        log.info("decryption share from %s for %s: d=%s T1=%s T2=%s z=%s h_%d=%s: %s%s",
                 member, _label(target), short(share["d"]), short(share["T1"]),
                 short(share["T2"]), short(share["z"]), index, short(h_i), reason,
                 "" if ok else ", rejected")
        if not ok:
            raise ValueError(f"decryption share REJECTED: {reason}")

    pending.append({k: (v if k == "index" else format(v, "x")) for k, v in share.items()})
    log.info("%s: %d of %d decryption shares (from %s)", _label(target), len(pending), t,
             ", ".join(f"M{s['index']}" for s in pending))
    if len(pending) < t:
        _save_state(server, state)
        return {"ok": True, "accepted": len(pending), "needed": t}

    chosen = [_to_ints(s) for s in pending]
    del state["pending"][key]                     # next opening starts a fresh round
    if target == "vault":
        state.pop("open_requested_by", None)
    _save_state(server, state)
    D = combine_decryption_shares(chosen, P, Q)
    who = ", ".join(f"M{s['index']}" for s in chosen)
    log.info("%s: combined shares of %s with Lagrange coefficients: D = c1^s = %s "
             "(s itself was never computed)", _label(target), who, short(D))
    if target == "vault":
        try:
            plaintext = open_vault(load_vault(PUBLIC_DIR / "vault.json"), D, P)
        except InvalidTag:
            log.info("VAULT DID NOT OPEN with the shares of %s: AES-GCM tag check failed, "
                     "so D is wrong (a decryption share was false)", who)
            return {"ok": True, "opened": False}
        (program_dir(server.name) / "vault_opened.txt").write_bytes(plaintext)
        log.info("m = c2 * D^(-1), file key = HKDF(m): VAULT OPENED by %s: %d bytes, saved to %s; first line: %s", who,
                 len(plaintext), program_dir(server.name) / "vault_opened.txt",
                 plaintext.decode("utf-8", "replace").splitlines()[0] if plaintext else "")
        return {"ok": True, "opened": True, "by": who}
    try:
        result = finish_vote(server, target, D, log)
    except ValueError as exc:
        return {"ok": True, "decrypted": False, "error": str(exc)}
    return {"ok": True, "decrypted": True, **result}


def register_operations(op) -> None:
    """Called by server.py with its @op decorator."""
    op("complaint")(handle_complaint)
    op("open-request")(handle_open_request)
    op("dec-target")(handle_target)
    op("dec-share")(handle_dec_share)


# ---------------------------------------------------------------- member side

def load_my_share(member) -> tuple[int, int]:
    data = json.loads((program_dir(member.name) / f"{member.name}.share").read_text(encoding="ascii"))
    return data["index"], int(data["share"], 16)


def check_my_share(member) -> bool:
    """Verify g^s_i against the commitments; complain (signed) and refuse if it fails."""
    commitments, t, n = load_commitments(member.founder_public_key)
    index, share = load_my_share(member)
    ok = index == _index_of(member.name) and verify_share(share, index, commitments, P, Q, G)
    member.log.info("share check: g^s_%d = h_%d = C_0*C_1^%d*...: %s (t=%d, n=%d, h_%d=%s)",
                    index, index, index, "OK" if ok else "FAILED", t, n, index,
                    short(verification_key(index, commitments, P, Q)))
    refuse_file = program_dir(member.name) / f"{member.name}.refuse"
    if ok:
        refuse_file.unlink(missing_ok=True)
        return True
    refuse_file.write_text("share failed verification", encoding="ascii")
    member.send_request("complaint", {"index": index,
                                      "reason": "my share does not match the founder's commitments"})
    member.log.info("I refuse to take part in any decryption until the founder fixes my share")
    return False


def send_decryption_share(member, target, cheat: bool = False) -> dict:
    if not check_my_share(member):
        return {"ok": False}
    commitments, _, _ = load_commitments(member.founder_public_key)
    index, share = load_my_share(member)
    if target == "vault":                         # read c1 from the public vault file
        reply = member.send_request("open-request", {})
        if not reply.get("ok"):
            return reply
        c1 = vault_c1(load_vault(PUBLIC_DIR / "vault.json"), P, Q)
    else:
        reply = member.send_request("dec-target", {"target": target})
        if not reply.get("ok"):
            return reply
        c1 = int(reply["c1"], 16)
    dec = make_decryption_share(share, index, c1, P, Q, G, commitments)
    del share
    if cheat:
        member.log.info("CHEAT (A5 demo): sending d_%d * g = %s instead of d_%d = %s",
                        index, short(dec["d"] * G % P), index, short(dec["d"]))
        dec["d"] = dec["d"] * G % P
    fields = ("d",) if "no-proof" in member.weak else ("d",) + PROOF_FIELDS
    if "no-proof" in member.weak:
        member.log.info("decryption share for %s: c1=%s d=%s, NO proof (--weak no-proof)",
                        _label(target), short(c1), short(dec["d"]))
    else:
        member.log.info("decryption share for %s: c1=%s d=%s, proof T1=%s T2=%s z=%s",
                        _label(target), short(c1), short(dec["d"]), short(dec["T1"]),
                        short(dec["T2"]), short(dec["z"]))
    body = {"target": target, "index": index, **{k: format(dec[k], "x") for k in fields}}
    return member.send_request("dec-share", body)


MEMBER_COMMANDS = "check-share | open-vault | decrypt <vote> | cheat-vault | cheat <vote>"


def run_vault_command(member, words: list[str]) -> bool:
    """Handle one typed Milestone 2 command; return False if it is not one of ours."""
    cmd, args = words[0].lower(), words[1:]
    if cmd == "check-share" and not args:
        check_my_share(member)
    elif cmd in ("open-vault", "cheat-vault") and not args:
        send_decryption_share(member, "vault", cheat=cmd == "cheat-vault")
    elif cmd in ("decrypt", "cheat") and len(args) == 1 and args[0].isdigit():
        send_decryption_share(member, int(args[0]), cheat=cmd == "cheat")
    else:
        return False
    return True
