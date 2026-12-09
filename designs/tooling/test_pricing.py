import random
import unittest
from pricing import Schedule, break_even_gwei


class ArithmeticTests(unittest.TestCase):
    def test_checkpoint_frequency_does_not_change_payment(self):
        rand = random.Random(761)
        p = Schedule(300_000,30_000,1_200_000,1_200_000)
        for _ in range(500):
            counts = [0]*4
            disbursed = prev = 0
            for _ in range(25):
                counts[rand.randrange(4)] += rand.randrange(100)
                due = p.cumulative_debit(counts)
                disbursed += due - prev
                prev = due
            self.assertEqual(disbursed,p.cumulative_debit(counts))
            self.assertLessEqual(disbursed,p.maximum(counts))
            self.assertLessEqual(p.maximum(counts)-disbursed,1)

    def test_bounds_and_fractional_rate(self):
        p = Schedule(300_000,30_000,1_200_000,1_200_000)
        self.assertEqual(p.cumulative_debit((1,0,0,0)),0)
        self.assertEqual(p.cumulative_debit((10,0,0,0)),3)
        self.assertEqual(p.maximum((1,0,0,0)),1)
        for bad in [(2**32,0,0,0),(-1,0,0,0),(1,0),(True,0,0,0)]:
            with self.assertRaises(ValueError):
                p.cumulative_debit(bad)
        self.assertEqual(break_even_gwei(100000,2000,.001),.005)
