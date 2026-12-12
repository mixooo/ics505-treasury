"""Treasury server (Milestone 1): signed handshake, encrypted channel,
zero-knowledge login, signed requests and the ledger.

    python -m treasury.server
    python -m treasury.server --weak unsigned-handshake      (attack A1)

Each member connection runs in its own thread. Milestones 2 and 3 add their
own request operations with the @op("name") decorator (see handle_spend).
"""
import argparse
import json
import socket
import threading

from .certificates import check_certificate, load_certificate, load_founder_public_key
from .channel import ChannelError, HandshakeError, server_handshake
from .config import (DEFAULT_N, G, GROUP, HOST, P, Q, SERVER_PORT, SOCKET_TIMEOUT_SECONDS,
                     WEAKNESS_NAMES, validate_group)
from .framing import ProtocolError
from .keys import load_private_key, program_dir, public_key_from_pem
from .logging_utils import get_logger
from .login import (is_group_element, make_challenge, make_nonce, verify_interactive_login,
                    verify_noninteractive_login)
from .requests import check_request
from .vault_ops import register_operations as register_vault_operations
from .vote_ops import (check_unsigned_ballot, log_ballot_signature,
                       register_operations as register_vote_operations)


def short(value) -> str:
    """First 8 hex digits of a number (or of a hex string) for the logs."""
    return (format(value, "x") if isinstance(value, int) else str(value))[:8]


# ---------------------------------------------------------------- request operations
# A handler gets (server, member_name, body, log) and returns a reply dict.
# Raise ValueError to reject the request (then it is NOT added to the ledger).

OP_HANDLERS = {}


def op(name):
    def register(func):
        OP_HANDLERS[name] = func
        return func
    return register


@op("spend")
def handle_spend(server, member, body, log):
    amount, reason = body.get("amount"), body.get("reason")
    if not (isinstance(amount, int) and not isinstance(amount, bool) and amount > 0):
        raise ValueError("amount must be a positive integer")
    if not isinstance(reason, str):
        raise ValueError("reason must be text")
    return {"ok": True, "message": f"spend {amount} for {reason} recorded"}


register_vote_operations(op)          # Milestone 3: propose-vote, ballot, close-vote, vote-status
register_vault_operations(op)         # Milestone 2: complaint, dec-target, dec-share


# ---------------------------------------------------------------- server state

class TreasuryServer:
    def __init__(self, name: str, n: int, weak: set[str], log):
        self.name = name
        self.members = {f"M{i}" for i in range(1, n + 1)}
        self.weak = weak
        self.log = log
        self.lock = threading.Lock()
        self.key = load_private_key(program_dir(name) / f"{name}.key")
        self.cert = load_certificate(name)
        self.founder_public_key = load_founder_public_key()
        self.state_file = program_dir(name) / "state.json"
        self.registry: dict[str, int] = {}     # name -> X_M (first one registered)
        self.last_seq: dict[str, int] = {}     # name -> last accepted seq
        self.used_nonces: set[int] = set()     # non-interactive login nonces already used
        self.ledger: list[dict] = []
        self._load_state()

    # -- persistence (the server's own private folder)
    def _load_state(self):
        if self.state_file.exists():
            s = json.loads(self.state_file.read_text(encoding="utf-8"))
            self.registry = {k: int(v, 16) for k, v in s["registry"].items()}
            self.last_seq = s["last_seq"]
            self.used_nonces = {int(v, 16) for v in s["used_nonces"]}
            self.ledger = s["ledger"]

    def save_state(self):
        self.state_file.write_text(json.dumps({
            "registry": {k: format(v, "x") for k, v in self.registry.items()},
            "last_seq": self.last_seq,
            "used_nonces": [format(v, "x") for v in self.used_nonces],
            "ledger": self.ledger}, indent=2), encoding="utf-8")

    def member_public_key(self, name: str):
        cert = load_certificate(name)
        ok, reason = check_certificate(cert, self.founder_public_key, name)
        if not ok:
            raise ValueError(f"certificate of {name}: {reason}")
        return public_key_from_pem(cert["public_key"])

    # -- one connection
    def handle_connection(self, sock: socket.socket, address) -> None:
        log = self.log
        sock.settimeout(None)
        try:
            conn = server_handshake(sock, self.key, self.cert, self.founder_public_key,
                                    self.members, self.weak, log)
        except (HandshakeError, ProtocolError, OSError) as exc:
            log.info("handshake from %s:%d REJECTED: %s; connection closed", *address, exc)
            sock.close()
            return

        name = conn.member
        session = {"logged_in": False, "R": None, "e": None, "N": None}
        try:
            while True:
                try:
                    msg = conn.recv()
                except ChannelError as exc:
                    log.info("frame from %s REJECTED: %s; connection closed", name, exc)
                    return
                if msg is None:
                    log.info("%s closed the connection", name)
                    return
                if "no-encryption" in self.weak:
                    log.info("received from %s in CLEAR (--weak no-encryption): %s", name, msg)
                reply = self.dispatch(name, session, msg)
                conn.send(reply)
        except (ProtocolError, OSError) as exc:
            log.info("connection with %s ended: %s", name, exc)
        finally:
            conn.close()

    def dispatch(self, name: str, session: dict, msg: dict) -> dict:
        kind = msg.get("type")
        try:
            if kind == "register":
                return self.on_register(name, msg)
            if kind == "login1":
                return self.on_login1(name, session, msg)
            if kind == "login2":
                return self.on_login2(name, session, msg)
            if kind == "nilogin-start":
                return self.on_nilogin_start(name, session)
            if kind == "nilogin":
                return self.on_nilogin(name, session, msg)
            if kind == "request":
                return self.on_request(name, session, msg)
            return {"ok": False, "error": f"unknown message type {kind!r}"}
        except (ValueError, TypeError, KeyError) as exc:
            self.log.info("message from %s rejected: %s", name, exc)
            return {"ok": False, "error": str(exc)}

    # -- registration and login
    def on_register(self, name, msg):
        X_M = int(msg["X_M"], 16)
        if not is_group_element(X_M, P, Q):
            raise ValueError("X_M is not a valid group element")
        with self.lock:
            if name in self.registry:
                self.log.info("register %s: already registered (X_M=%s); keeping the first X_M",
                              name, short(self.registry[name]))
                return {"ok": True, "registered": "already"}
            self.registry[name] = X_M
            self.save_state()
        self.log.info("register %s: X_M=%s stored", name, short(X_M))
        return {"ok": True, "registered": "new"}

    def on_login1(self, name, session, msg):
        if name not in self.registry:
            raise ValueError(f"{name} is not registered")
        session["R"] = int(msg["R"], 16)
        session["e"] = make_challenge()
        return {"ok": True, "e": format(session["e"], "x")}

    def on_login2(self, name, session, msg):
        R, e = session["R"], session["e"]
        session["R"] = session["e"] = None            # one challenge, one answer
        if R is None:
            raise ValueError("no login in progress")
        z = int(msg["z"], 16)
        X_M = self.registry[name]
        ok = verify_interactive_login(R, z, e, X_M, P, Q, G)
        self.log.info("login %s (interactive): R=%s e=%s z=%s g^z = R*X^e: %s",
                      name, short(R), short(e), short(z), "OK" if ok else "FAILED")
        session["logged_in"] = ok
        return {"ok": ok}

    def on_nilogin_start(self, name, session):
        if name not in self.registry:
            raise ValueError(f"{name} is not registered")
        session["N"] = make_nonce()
        return {"ok": True, "N": format(session["N"], "x")}

    def on_nilogin(self, name, session, msg):
        N = int(msg["N"], 16)
        issued, session["N"] = session["N"], None
        with self.lock:
            if N != issued or N in self.used_nonces:
                self.log.info("login %s (non-interactive): N=%s was not issued for this login or "
                              "was already used: REJECTED", name, short(N))
                session["logged_in"] = False
                return {"ok": False, "error": "nonce not valid"}
            self.used_nonces.add(N)
            self.save_state()
        R, z = int(msg["R"], 16), int(msg["z"], 16)
        ok, e = verify_noninteractive_login(name, R, z, self.registry[name], N, P, Q, G)
        self.log.info("login %s (non-interactive): N=%s R=%s e=H(login,...)=%s z=%s "
                      "g^z = R*X^e: %s", name, short(N), short(R), short(e), short(z),
                      "OK" if ok else "FAILED")
        session["logged_in"] = ok
        return {"ok": ok}

    # -- signed requests
    def on_request(self, name, session, msg):
        if not session["logged_in"]:
            raise ValueError("log in first")
        request = {k: msg.get(k) for k in ("op", "seq", "body", "sig")}
        handler = OP_HANDLERS.get(request["op"])
        if handler is None:
            raise ValueError(f"unknown operation {request['op']!r}")
        with self.lock:
            last = self.last_seq.get(name, 0)
            if request["op"] == "ballot" and "unsigned-ballots" in self.weak:    # attack A7
                ok, reason = check_unsigned_ballot(request, last)
            else:
                ok, reason = check_request(self.member_public_key(name), GROUP, name, request, last)
            if not ok:
                self.log.info("request %s seq %s %s: %s, REJECTED",
                              name, request["seq"], request["op"], reason)
                if request["op"] == "ballot":
                    log_ballot_signature(self, name, request["body"], self.log)
                return {"ok": False, "error": reason}
            try:
                reply = handler(self, name, request["body"], self.log)
            except ValueError as exc:
                self.log.info("request %s seq %s %s: signature OK but refused: %s",
                              name, request["seq"], request["op"], exc)
                return {"ok": False, "error": str(exc)}
            self.last_seq[name] = request["seq"]
            self.ledger.append({"member": name, "seq": request["seq"], "op": request["op"],
                                "body": request["body"], "sig": request["sig"][:16]})
            self.save_state()
        self.log.info("request %s seq %s %s %s: %s, added to ledger (entry %d)",
                      name, request["seq"], request["op"], json.dumps(request["body"]),
                      reason, len(self.ledger))
        return reply


def main() -> None:
    parser = argparse.ArgumentParser(description="Treasury server")
    parser.add_argument("--name", default="server")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--n", type=int, default=DEFAULT_N, help="number of members")
    parser.add_argument("--weak", action="append", default=[], choices=sorted(WEAKNESS_NAMES),
                        help="switch on a deliberate weakness (may be repeated)")
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)
    weak = set(args.weak)
    for w in sorted(weak):
        log.warning("WEAK MODE: --weak %s is ON", w)
    server = TreasuryServer(args.name, args.n, weak, log)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((args.host, args.port))
        listener.listen()
        listener.settimeout(1.0)          # so that Ctrl+C works on Windows
        log.info("listening on %s:%d (group %s)", args.host, args.port, GROUP)
        try:
            while True:
                try:
                    sock, address = listener.accept()
                except socket.timeout:
                    continue
                log.info("connection from %s:%d", *address)
                threading.Thread(target=server.handle_connection, args=(sock, address),
                                 daemon=True).start()
        except KeyboardInterrupt:
            log.info("server stopped")


if __name__ == "__main__":
    main()