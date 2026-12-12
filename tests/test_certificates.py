"""Milestone 1, stage 1: keys and certificates."""
import unittest
from datetime import date

from treasury.certificates import check_certificate, create_certificate, verify_certificate
from treasury.config import GROUP
from treasury.keys import (generate_private_key, public_key_to_pem, sign_json, verify_json,
                           load_private_key, save_private_key)

EXPIRES = "2026-12-31"
TODAY = date(2026, 12, 12)


class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.founder = generate_private_key()
        self.member = generate_private_key()
        self.cert = create_certificate(self.founder, "M1",
                                       public_key_to_pem(self.member.public_key()), EXPIRES).to_dict()

    def check(self, cert, name="M1", founder=None, today=TODAY):
        return check_certificate(cert, (founder or self.founder).public_key(), name, today)

    def test_valid_certificate_accepted(self):
        ok, reason = self.check(self.cert)
        self.assertTrue(ok, reason)
        self.assertEqual(self.cert["group"], GROUP)
        self.assertTrue(verify_certificate(self.cert, self.founder.public_key(), "M1", TODAY))

    def test_signed_by_someone_else_refused(self):
        mallory = generate_private_key()
        forged = create_certificate(mallory, "M1",
                                    public_key_to_pem(self.member.public_key()), EXPIRES).to_dict()
        ok, reason = self.check(forged)
        self.assertFalse(ok)
        self.assertIn("signature", reason)

    def test_other_group_refused(self):
        other = dict(self.cert, group="19007172-19007305-19008811")
        other["sig"] = sign_json(self.founder, {k: other[k] for k in
                                                ("group", "name", "public_key", "expires")})
        ok, reason = self.check(other)
        self.assertFalse(ok)
        self.assertIn("wrong group", reason)

    def test_wrong_name_refused(self):
        ok, reason = self.check(self.cert, name="M2")
        self.assertFalse(ok)
        self.assertIn("wrong name", reason)

    def test_expired_refused(self):
        ok, reason = self.check(self.cert, today=date(2027, 1, 1))
        self.assertFalse(ok)
        self.assertIn("expired", reason)

    def test_changed_field_breaks_signature(self):
        other_key = public_key_to_pem(generate_private_key().public_key())
        ok, _ = self.check(dict(self.cert, public_key=other_key))
        self.assertFalse(ok)

    def test_malformed_refused(self):
        self.assertFalse(self.check({k: v for k, v in self.cert.items() if k != "sig"})[0])
        self.assertFalse(self.check("not a dict")[0])
        self.assertFalse(self.check(dict(self.cert, sig="zz"))[0])


class KeyTests(unittest.TestCase):
    def test_signature_round_trip(self):
        key = generate_private_key()
        sig = sign_json(key, ["x", 1])
        self.assertTrue(verify_json(key.public_key(), ["x", 1], sig))
        self.assertFalse(verify_json(key.public_key(), ["x", 2], sig))

    def test_private_key_file_round_trip(self):
        import tempfile
        from pathlib import Path
        key = generate_private_key()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "M1.key"
            save_private_key(key, path)
            loaded = load_private_key(path)
        self.assertEqual(public_key_to_pem(loaded.public_key()), public_key_to_pem(key.public_key()))


if __name__ == "__main__":
    unittest.main()