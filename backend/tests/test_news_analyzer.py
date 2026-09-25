import unittest
from app.services.news_analyzer import analyze_news_details

class TestNewsAnalyzer(unittest.TestCase):
    def test_legitimate_factual_news(self):
        text = "The central bank announced an adjustment to benchmark interest rates following monthly economic data, according to an official spokesperson cited by Reuters."
        result = analyze_news_details(text)
        self.assertEqual(result["label"], "LIKELY-CREDIBLE")
        self.assertLess(result["score"], 30)

    def test_sensational_clickbait_and_viral_panic(self):
        text = "SHOCKING TRUTH: The secret miracle cure that doctors hate and government is hiding! SHARE BEFORE DELETED by corrupt media right now!!!"
        result = analyze_news_details(text)
        self.assertEqual(result["label"], "FAKE-RISK")
        self.assertGreaterEqual(result["score"], 60)
        self.assertIn("clickbait_phrases", result["evidence"])
        self.assertIn("viral_triggers", result["evidence"])

if __name__ == "__main__":
    unittest.main()
