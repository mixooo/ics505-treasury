"""Treasury member (Milestone 1): handshake, registration, both logins and
signed requests over the encrypted channel.

    python -m treasury.member --name M1
        connects, registers (first run only), logs in both ways, then waits
        for commands typed in the terminal:
            spend 50 pizza      signed request
            tamper 50 pizza     sign, then change the amount (server must reject)
            replay              resend the last signed request (server must reject)
            propose 50 pizza    open a vote; also: vote 1 yes, close 1, status 1
            open-vault          send my decryption share; also: check-share,
                                decrypt 1, cheat-vault, cheat 1 (attack A5)
            quit
    python -m treasury.member --name M1 --do "spend 50 pizza" --do quit
        the same, but runs the given commands and exits (for scripted runs)

    --port 6000 connects through Mallory's proxy (attack A1).
"""
import argparse
import socket

from .certificates import load_certificate, load_founder_public_key
from .channel import ChannelError, HandshakeError, member_handshake
from .config import G, GROUP, HOST, P, Q, SERVER_PORT, SOCKET_TIMEOUT_SECONDS, WEAKNESS_NAMES, validate_group
from .framing import ProtocolError
from .keys import load_private_key, program_dir
from .logging_utils import get_logger
from .login import (make_commitment, make_interactive_response, make_noninteractive_response,
                    register_login_secret)
from .requests import sign_request
from .vault_ops import MEMBER_COMMANDS as VAULT_COMMANDS, run_vault_command
from .vote_ops import MEMBER_COMMANDS, run_vote_command


def short(value) -> str:
    return (format(value, "x") if isinstance(value, int) else str(value))[:8]


class Member:
    def __init__(self, name: str, weak: set[str], log):
        self.name = name
        self.weak = weak
        self.log = log
        self.folder = program_dir(name)
        self.key = load_private_key(self.folder / f"{name}.key")
        self.cert = load_certificate(name)
        self.founder_public_key = load_founder_public_key()
        self.secret_file = self.folder / f"{name}.login.secret"
        self.seq_file = self.folder / f"{name}.seq"
        self.conn = None
        self.last_request = None

    # -- connection
    def connect(self, host: str, port: int) -> None:
        sock = socket.create_connection((host, port), timeout=SOCKET_TIMEOUT_SECONDS)
        self.log.info("connected to %s:%d", host, port)
        self.conn = member_handshake(sock, self.name, self.key, self.cert,
                                     self.founder_public_key, self.weak, self.log)

    def call(self, message: dict) -> dict:
        self.conn.send(message)
        reply = self.conn.recv()
        if reply is None:
            raise ProtocolError("server closed the connection")
        return reply

    # -- registration: x_M is separate from the ECDSA key and never leaves this folder
    def register_if_needed(self) -> None:
        if self.secret_file.exists():
            return
        x_M, X_M = register_login_secret(self.name, P, Q, G)
        self.secret_file.write_text(format(x_M, "x"), encoding="ascii")
        reply = self.call({"type": "register", "X_M": format(X_M, "x")})
        self.log.info("registered login key X_M=%s: server says %s", short(X_M), reply)

    def login_secret(self) -> tuple[int, int]:
        x_M = int(self.secret_file.read_text(encoding="ascii"), 16)
        return x_M, pow(G, x_M, P)

    # -- logins
    def login_interactive(self) -> bool:
        x_M, _ = self.login_secret()
        k, R = make_commitment(P, Q, G)
        reply = self.call({"type": "login1", "R": format(R, "x")})
        e = int(reply["e"], 16)
        z = make_interactive_response(x_M, k, e, Q)
        del k
        reply = self.call({"type": "login2", "z": format(z, "x")})
        self.log.info("login (interactive): sent R=%s, got e=%s, sent z=%s: %s",
                      short(R), short(e), short(z), "OK" if reply.get("ok") else "FAILED")
        return bool(reply.get("ok"))

    def login_noninteractive(self) -> bool:
        x_M, X_M = self.login_secret()
        reply = self.call({"type": "nilogin-start"})
        N = int(reply["N"], 16)
        R, z = make_noninteractive_response(self.name, x_M, X_M, N, P, Q, G)
        reply = self.call({"type": "nilogin", "N": format(N, "x"),
                           "R": format(R, "x"), "z": format(z, "x")})
        self.log.info("login (non-interactive): got N=%s, sent R=%s z=%s: %s",
                      short(N), short(R), short(z), "OK" if reply.get("ok") else "FAILED")
        return bool(reply.get("ok"))

    # -- signed requests
    def next_seq(self) -> int:
        seq = int(self.seq_file.read_text()) + 1 if self.seq_file.exists() else 1
        self.seq_file.write_text(str(seq))
        return seq

    def send_request(self, op: str, body: dict, tamper=None) -> dict:
        request = sign_request(self.key, GROUP, self.name, self.next_seq(), op, body)
        if tamper:
            request = dict(request, body=tamper(dict(request["body"])))
        reply = self.call({"type": "request", **request})
        if reply.get("ok"):
            self.last_request = request        # remembered for the 'replay' command
        self.log.info("request seq %d %s %s: server says %s",
                      request["seq"], op, request["body"], reply)
        return reply

    def run_command(self, line: str) -> bool:
        """Run one typed command; return False to stop."""
        words = line.split()
        if not words:
            return True
        cmd = words[0].lower()
        if cmd == "quit":
            return False
        if cmd in ("spend", "tamper") and len(words) >= 3 and words[1].isdigit():
            body = {"amount": int(words[1]), "reason": " ".join(words[2:])}
            if cmd == "spend":
                self.send_request("spend", body)
            else:
                self.log.info("TAMPER: signing amount %s, then changing it to %s before sending",
                              body["amount"], body["amount"] * 10)
                self.send_request("spend", body,
                                  tamper=lambda b: dict(b, amount=b["amount"] * 10))
            return True
        if cmd == "replay" and self.last_request:
            self.log.info("REPLAY: resending the last signed request (seq %d)", self.last_request["seq"])
            reply = self.call({"type": "request", **self.last_request})
            self.log.info("replayed seq %d: server says %s", self.last_request["seq"], reply)
            return True
        if run_vote_command(self, words):
            return True
        if run_vault_command(self, words):
            return True
        print("commands: spend <amount> <reason> | tamper <amount> <reason> | replay | quit")
        print("votes:    " + MEMBER_COMMANDS)
        print("treasury: " + VAULT_COMMANDS)
        return True


def main() -> None:
    parser = argparse.ArgumentParser(description="Treasury member")
    parser.add_argument("--name", default="M1")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--login", choices=["interactive", "ni", "both"], default="both")
    parser.add_argument("--do", action="append", default=[],
                        help='command to run, e.g. --do "spend 50 pizza" (may be repeated)')
    parser.add_argument("--weak", action="append", default=[], choices=sorted(WEAKNESS_NAMES))
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)
    weak = set(args.weak)
    for w in sorted(weak):
        log.warning("WEAK MODE: --weak %s is ON", w)

    member = Member(args.name, weak, log)
    try:
        member.connect(args.host, args.port)
        member.conn.sock.settimeout(None)
        member.register_if_needed()
        if args.login in ("interactive", "both") and not member.login_interactive():
            return
        if args.login in ("ni", "both") and not member.login_noninteractive():
            return
        if args.do:
            for line in args.do:
                if not member.run_command(line):
                    break
        else:
            print("type: spend <amount> <reason> | tamper <amount> <reason> | replay | quit")
            while True:
                try:
                    line = input(f"{args.name}> ")
                except EOFError:
                    break
                if not member.run_command(line):
                    break
    except HandshakeError as exc:
        log.info("handshake REJECTED: %s; connection closed", exc)
    except (ChannelError, ProtocolError, OSError) as exc:
        log.info("connection ended: %s", exc)
    finally:
        if member.conn:
            member.conn.close()


if __name__ == "__main__":
    main()