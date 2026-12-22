"""Dependency-free tests for Module 4 helper functions."""
import unittest
from retrieval.hybrid_retriever import tokenize, reciprocal_rank_fusion, HybridRetriever


class RetrievalTests(unittest.TestCase):
    def test_cyber_tokens(self):
        tokens = tokenize("CVE-2021-44228 192.0.2.1 T1059.001 example.org")
        for token in ["cve-2021-44228", "192.0.2.1", "t1059.001", "example.org"]:
            self.assertIn(token, tokens)

    def test_fusion(self):
        result = reciprocal_rank_fusion(["a", "b"], ["b", "c"])
        self.assertEqual(result[0][0], "b")
        self.assertAlmostEqual(result[0][1], 1/62 + 1/61)
        self.assertEqual(len(result), 3)

    def test_duplicates(self):
        self.assertEqual(reciprocal_rank_fusion(["a", "a"], []), [("a", 1/61)])

    def test_context_limit(self):
        retriever = HybridRetriever.__new__(HybridRetriever)
        results = [{"id": "1", "metadata": {"page": 1}, "text": "x" * 1000}]
        context = retriever.build_context(results, max_chars=100)
        self.assertLessEqual(len(context), 100)
        self.assertIn("Evidence 1", context)


if __name__ == "__main__":
    unittest.main()
