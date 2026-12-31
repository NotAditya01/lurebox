import unittest
from demo_report import BASELINE, BRANCHES, compare, labels

class ComparisonTests(unittest.TestCase):
    def test_same(self):
        self.assertEqual(compare({"a"}, {"a"}), ({"a"}, set(), set()))

    def test_added_and_missing(self):
        self.assertEqual(compare({"a", "c"}, {"a", "b"}), ({"a"}, {"c"}, {"b"}))

    def test_empty_baseline(self):
        self.assertEqual(compare({"a"}, set()), (set(), {"a"}, set()))

    def test_labels_are_sorted_and_empty_is_marked(self):
        self.assertEqual(labels({"b", "a"}), "a, b")
        self.assertEqual(labels(set()), "-")

    def test_fixture_control_and_install(self):
        self.assertEqual(compare(BRANCHES["Control"], BASELINE), (BASELINE, set(), set()))
        self.assertEqual(compare(BRANCHES["Install"], BASELINE)[1], {"E3 setup-marker"})

if __name__ == "__main__":
    unittest.main()
