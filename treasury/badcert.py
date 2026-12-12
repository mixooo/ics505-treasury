"""Live demo of the three certificate refusals in Milestone 1 "Show live".

    python -m treasury.badcert --kind other-founder
        connects to the server as M1 with a certificate signed by a key that
        is NOT the founder's  -> server: "founder signature INVALID"
    python -m treasury.badcert --kind other-group
        connects to the server as M1 with a certificate for ANOTHER group
        (signed with our founder's key, so only the group check can catch it;
        for this demo the tool acts as the founder)  -> server: "wrong group"
    python -m treasury.badcert --kind wrong-name
        pretends to be the server on port 6000 and shows M1's (valid,
        founder-signed) certificate instead of the server's. Then run
            python -m treasury.member --name M1 --port 6000
        -> M1: "wrong name M1 (expected server)"
"""
import argparse
import socket

from .certificates import create_certificate, load_certificate, load_founder_public_key
from .channel import HandshakeError, generate_p256_keypair, member_handshake, point_to_hex
from .config import HOST, MALLORY_PORT, SERVER_PORT, validate_group
from .framing import ProtocolError, recv_json, send_json
from .keys import generate_private_key, load_private_key, program_dir, sign_json
from .logging_utils import get_logger

OTHER_GROUP = "19007172-19007305-19008811"     # the example GROUP from the Overview


def connect_with(cert: dict, log) -> None:
    sock = socket.create_connection((HOST, SERVER_PORT))
    log.info("connecting to the server as %s with certificate group=%s sig=%s...",
             cert["name"], cert["group"], cert["sig"][:16])
    try:
        member_handshake(sock, cert["name"], None, cert, load_founder_public_key(), set(), log)
        log.info("UNEXPECTED: the server accepted the bad certificate")
    except (HandshakeError, ProtocolError, OSError) as exc:
        log.info("the server refused the handshake and closed the connection (%s); "
                 "see the server log for the reason", exc)
    finally:
        sock.close()


def other_founder(log) -> None:
    impostor = generate_private_key()                 # not the founder's key
    pem = load_certificate("M1")["public_key"]
    cert = create_certificate(impostor, "M1", pem, "2026-12-31").to_dict()
    log.info("made a certificate for M1 signed by an impostor key, not by the founder")
    connect_with(cert, log)


def other_group(log) -> None:
    founder_key = load_private_key(program_dir("founder") / "founder.key")
    cert = load_certificate("M1")
    cert["group"] = OTHER_GROUP
    cert["sig"] = sign_json(founder_key, {k: cert[k] for k in ("group", "name", "public_key", "expires")})
    log.info("made a founder-signed certificate for M1 in another group: %s", OTHER_GROUP)
    connect_with(cert, log)


def wrong_name(log) -> None:
    m1_cert = load_certificate("M1")                 # valid and founder-signed, but name M1
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((HOST, MALLORY_PORT))
        listener.listen()
        log.info("fake server on port %d: I will show M1's certificate instead of the server's. "
                 "Now run: python -m treasury.member --name M1 --port %d", MALLORY_PORT, MALLORY_PORT)
        sock, _ = listener.accept()
        with sock:
            msg = recv_json(sock)
            log.info("member %s connected; sending certificate with name=%s",
                     msg.get("cert", {}).get("name"), m1_cert["name"])
            _, Y_pub = generate_p256_keypair()
            send_json(sock, {"cert": m1_cert, "Y": point_to_hex(Y_pub), "sig": "00"})
            if recv_json(sock) is None:
                log.info("the member refused the certificate and closed the connection")


def main() -> None:
    parser = argparse.ArgumentParser(description="Show the three certificate refusals live")
    parser.add_argument("--kind", required=True, choices=["other-founder", "other-group", "wrong-name"])
    args = parser.parse_args()
    validate_group()
    log = get_logger("badcert")
    {"other-founder": other_founder, "other-group": other_group, "wrong-name": wrong_name}[args.kind](log)


if __name__ == "__main__":
    main()