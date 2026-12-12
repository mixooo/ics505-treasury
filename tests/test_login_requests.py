"""Milestone 1, stages 4-5: zero-knowledge login and signed requests."""
import unittest

from treasury.config import G, GROUP, P, Q
from treasury.keys import generate_private_key
from treasury.login import (is_group_element, make_challenge, make_commitment,
                            make_interactive_response, make_noninteractive_response,
                            register_login_secret, verify_interactive_login,
                            verify_noninteractive_login)
from treasury.requests import check_request, sign_request


class LoginTests(unittest.TestCase):
    def setUp(self):
        self.x_M, self.X_M = register_login_secret("M1", P, Q, G)

    def test_interactive_login_accepted(self):
        k, R = make_commitment(P, Q, G)
        e = make_challenge()
        self.assertLess(e, 2**128)
        z = make_interactive_response(self.x_M, k, e, Q)
        self.assertTrue(verify_interactive_login(R, z, e, self.X_M, P, Q, G))

    def test_interactive_login_with_wrong_secret_rejected(self):
        k, R = make_commitment(P, Q, G)
        e = make_challenge()
        z = make_interactive_response((self.x_M + 1) % Q, k, e, Q)
        self.assertFalse(verify_interactive_login(R, z, e, self.X_M, P, Q, G))

    def test_changed_z_or_e_rejected(self):
        k, R = make_commitment(P, Q, G)
        e = make_challenge()
        z = make_interactive_response(self.x_M, k, e, Q)
        self.assertFalse(verify_interactive_login(R, (z + 1) % Q, e, self.X_M, P, Q, G))
        self.assertFalse(verify_interactive_login(R, z, e + 1, self.X_M, P, Q, G))

    def test_bad_group_elements_rejected(self):
        for bad in (0, 1, P - 1, P - 4, P, P + 5):  # p-1 and p-4 are not in the order-q subgroup
            self.assertFalse(is_group_element(bad, P, Q))
        self.assertTrue(is_group_element(G, P, Q))

    def test_noninteractive_login(self):
        N = make_challenge()
        R, z = make_noninteractive_response("M1", self.x_M, self.X_M, N, P, Q, G)
        ok, e = verify_noninteractive_login("M1", R, z, self.X_M, N, P, Q, G)
        self.assertTrue(ok)
        # the proof is bound to N and to the name
        self.assertFalse(verify_noninteractive_login("M1", R, z, self.X_M, N + 1, P, Q, G)[0])
        self.assertFalse(verify_noninteractive_login("M2", R, z, self.X_M, N, P, Q, G)[0])

    def test_secret_is_never_part_of_the_messages(self):
        k, R = make_commitment(P, Q, G)
        e = make_challenge()
        z = make_interactive_response(self.x_M, k, e, Q)
        self.assertNotIn(self.x_M, (R, e, z))


class SignedRequestTests(unittest.TestCase):
    def setUp(self):
        self.key = generate_private_key()
        self.pub = self.key.public_key()
        self.req = sign_request(self.key, GROUP, "M1", 5, "spend", {"amount": 50, "reason": "pizza"})

    def test_valid_request_accepted(self):
        ok, reason = check_request(self.pub, GROUP, "M1", self.req, last_sequence=4)
        self.assertTrue(ok, reason)

    def test_changed_body_rejected(self):
        changed = dict(self.req, body={"amount": 500, "reason": "pizza"})
        ok, reason = check_request(self.pub, GROUP, "M1", changed, 4)
        self.assertFalse(ok)
        self.assertIn("signature", reason)

    def test_repeated_or_old_seq_rejected(self):
        self.assertFalse(check_request(self.pub, GROUP, "M1", self.req, last_sequence=5)[0])
        self.assertFalse(check_request(self.pub, GROUP, "M1", self.req, last_sequence=9)[0])

    def test_request_bound_to_member_and_group(self):
        self.assertFalse(check_request(self.pub, GROUP, "M2", self.req, 4)[0])
        self.assertFalse(check_request(self.pub, "other-group", "M1", self.req, 4)[0])

    def test_other_key_rejected(self):
        other = generate_private_key().public_key()
        self.assertFalse(check_request(other, GROUP, "M1", self.req, 4)[0])

    def test_malformed_rejected(self):
        self.assertFalse(check_request(self.pub, GROUP, "M1", dict(self.req, seq="5"), 4)[0])
        self.assertFalse(check_request(self.pub, GROUP, "M1", {"op": "spend"}, 4)[0])


if __name__ == "__main__":
    unittest.main()