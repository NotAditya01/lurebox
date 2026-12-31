import unittest
from collections import Counter
from synthetic_counts import BASELINE, BRANCHES, compare_counts, labels, render

class CountComparisonTests(unittest.TestCase):
    def test_duplicate_counts(self):
        shared, added, missing = compare_counts(("a", "a", "c"), ("a", "a", "a", "b"))
        self.assertEqual(shared, Counter({"a": 2}))
        self.assertEqual(added, Counter({"c": 1}))
        self.assertEqual(missing, Counter({"a": 1, "b": 1}))

    def test_same_and_empty(self):
        self.assertEqual(compare_counts(("a", "a"), ("a", "a")), (Counter(a=2), Counter(), Counter()))
        self.assertEqual(compare_counts((), ("a",)), (Counter(), Counter(), Counter(a=1)))
        self.assertEqual(compare_counts(("a",), ()), (Counter(), Counter(a=1), Counter()))

    def test_fixture_counts(self):
        self.assertEqual(compare_counts(BRANCHES["Control"], BASELINE)[1:], (Counter(), Counter()))
        self.assertEqual(compare_counts(BRANCHES["Install"], BASELINE)[1], Counter({"E3 setup-marker": 2}))
        self.assertEqual(compare_counts(BRANCHES["Runtime"], BASELINE)[2], Counter({"E2 fixture-ready": 1}))

    def test_render_is_deterministic_and_labeled(self):
        self.assertEqual(labels(Counter({"b": 2, "a": 1})), "a x1, b x2")
        self.assertEqual(labels(Counter()), "-")
        self.assertEqual(render(), render())
        self.assertIn("not collected evidence or a verdict", render())
        self.assertIn("Counts do not establish order", render())

if __name__ == "__main__":
    unittest.main()
