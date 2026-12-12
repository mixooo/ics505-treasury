"""Milestone 1 signed requests and sequence-number replay protection.

After login every request is {"op", "seq", "body"} plus "sig", the member's
ECDSA signature on canonical_json(["request", GROUP, name, seq, op, body]).
The server accepts a request only if the signature verifies and seq is larger
than the member's last accepted seq.

Other milestones use this for their own operations, for example
    sign_request(key, GROUP, "M3", 7, "dec-share", {...})
"""
from .keys import sign_json, verify_json


def request_transcript(group: str, name: str, seq: int, op: str, body: dict) -> list:
    return ["request", group, name, seq, op, body]


def sign_request(private_key, group: str, name: str, seq: int, op: str, body: dict) -> dict:
    """ECDSA-sign canonical_json(request_transcript(...)); return the message to send."""
    sig = sign_json(private_key, request_transcript(group, name, seq, op, body))
    return {"op": op, "seq": seq, "body": body, "sig": sig}


def check_request(public_key, group: str, name: str, request: dict,
                  last_sequence: int) -> tuple[bool, str]:
    """Return (accepted, reason). `name` is the member authenticated on the channel."""
    if not isinstance(request, dict):
        return False, "malformed request"
    op, seq, body, sig = (request.get(k) for k in ("op", "seq", "body", "sig"))
    if not (isinstance(op, str) and isinstance(body, dict) and isinstance(sig, str)
            and isinstance(seq, int) and not isinstance(seq, bool)):
        return False, "malformed request"
    if not verify_json(public_key, request_transcript(group, name, seq, op, body), sig):
        return False, "signature INVALID"
    if seq <= last_sequence:
        return False, f"seq {seq} is not larger than last seq {last_sequence} (replay)"
    return True, "signature OK"


def verify_request(public_key, request: dict, last_sequence: int,
                   group: str | None = None, name: str | None = None) -> bool:
    from .config import GROUP
    return check_request(public_key, group or GROUP, name or "", request, last_sequence)[0]