"""Checks that P, Q, G in config.py are exactly the values the Overview requires."""
import unittest

from treasury.config import G, P, Q


def pi_times_2_to_the(bits: int) -> int:
    """floor(pi * 2^bits), computed with Machin's formula in integers."""
    one = 1 << (bits + 64)

    def arctan_inverse(x: int) -> int:
        total, term, n, sign = 0, one // x, 1, 1
        while term:
            total += sign * (term // n)
            term //= x * x
            n += 2
            sign = -sign
        return total

    return (4 * (4 * arctan_inverse(5) - arctan_inverse(239))) >> 64


class GroupParameterTests(unittest.TestCase):
    def test_p_is_the_rfc3526_group14_prime(self):
        # RFC 3526 section 3: p = 2^2048 - 2^1984 - 1 + 2^64 * ( [2^1918 pi] + 124476 )
        expected = 2**2048 - 2**1984 - 1 + 2**64 * (pi_times_2_to_the(1918) + 124476)
        self.assertEqual(P, expected)
        self.assertEqual(P.bit_length(), 2048)

    def test_q_and_g(self):
        self.assertEqual(Q, (P - 1) // 2)
        self.assertEqual(G, 4)
        self.assertEqual(pow(G, Q, P), 1)   # g lies in the subgroup of order q
        self.assertNotEqual(G % P, 1)


if __name__ == "__main__":
    unittest.main()