import unittest
from backend.discovery.models import Asset
from backend.discovery.fingerprint import analyze_web_response, fingerprint_asset

class TestWebFingerprint(unittest.TestCase):
    
    def test_server_header_detection(self):
        headers = {"Server": "Apache/2.4.41 (Ubuntu)"}
        techs = analyze_web_response(headers, "")
        self.assertIn("Apache (Server header)", techs)
        self.assertEqual(len(techs), 1)

    def test_x_powered_by_detection(self):
        headers = {"x-powered-by": "PHP/7.4.3"}
        techs = analyze_web_response(headers, "")
        self.assertIn("PHP (X-Powered-By header)", techs)
        self.assertEqual(len(techs), 1)

    def test_html_meta_marker_detection(self):
        html = '<html><head><meta name="generator" content="WordPress 5.8" /></head><body></body></html>'
        techs = analyze_web_response({}, html)
        self.assertIn("WordPress (meta generator)", techs)


    def test_wordpress_meta_detection_with_reordered_attributes(self):
        html = '<meta content="WordPress 6.0" name="generator">'
        techs = analyze_web_response({}, html)
        self.assertIn("WordPress (meta generator)", techs)

    def test_malformed_meta_input_does_not_trigger_wordpress(self):
        html = "<meta " * 6400 + "x"
        techs = analyze_web_response({}, html)
        self.assertNotIn("WordPress (meta generator)", techs)

    def test_multiple_technologies(self):
        headers = {
            "Server": "nginx/1.18.0",
            "X-Powered-By": "Express"
        }
        html = '<div id="__next"></div>'
        techs = analyze_web_response(headers, html)
        self.assertIn("Nginx (Server header)", techs)
        self.assertIn("Next.js (HTML id)", techs)
        self.assertEqual(len(techs), 2) # Express is not currently in signatures, testing what is
        
    def test_no_technology_detected(self):
        headers = {"Content-Type": "text/html"}
        html = "<html><body>Hello World</body></html>"
        techs = analyze_web_response(headers, html)
        self.assertEqual(len(techs), 0)

    def test_case_insensitive_header_handling(self):
        headers = {"sErVeR": "nGiNx", "X-pOWerEd-By": "pHp"}
        techs = analyze_web_response(headers, "")
        self.assertIn("Nginx (Server header)", techs)
        self.assertIn("PHP (X-Powered-By header)", techs)

    def test_false_positive_conservative_detection(self):
        # Should not trigger WordPress just because the word "WordPress" is in a paragraph
        html = '<p>We love writing about wordpress.</p>'
        techs = analyze_web_response({}, html)
        self.assertEqual(len(techs), 0)

    def test_handling_missing_empty_response(self):
        techs = analyze_web_response({}, "")
        self.assertEqual(len(techs), 0)
        
        techs = analyze_web_response({"Server": ""}, None)
        self.assertEqual(len(techs), 0)

if __name__ == "__main__":
    unittest.main()
