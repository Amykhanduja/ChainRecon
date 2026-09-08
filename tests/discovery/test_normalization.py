import unittest
from backend.discovery.normalization import normalize_hostname, is_valid_subdomain

class TestNormalization(unittest.TestCase):
    def test_normalize_hostname(self):
        self.assertEqual(normalize_hostname("WWW.EXAMPLE.COM"), "www.example.com")
        self.assertEqual(normalize_hostname("  api.example.com  "), "api.example.com")
        self.assertEqual(normalize_hostname("test.example.com."), "test.example.com")
        self.assertEqual(normalize_hostname("*.example.com"), "example.com")
        self.assertEqual(normalize_hostname("https://dev.example.com/path?q=1"), "dev.example.com")
        self.assertEqual(normalize_hostname("http://staging.example.com:8080/"), "staging.example.com")

    def test_is_valid_subdomain(self):
        root = "example.com"
        self.assertTrue(is_valid_subdomain("example.com", root))
        self.assertTrue(is_valid_subdomain("www.example.com", root))
        self.assertTrue(is_valid_subdomain("api.dev.example.com", root))
        
        self.assertFalse(is_valid_subdomain("example.com.evil.com", root))
        self.assertFalse(is_valid_subdomain("evil-example.com", root))
        self.assertFalse(is_valid_subdomain("notexample.com", root))
        self.assertFalse(is_valid_subdomain("example.co", root))

if __name__ == '__main__':
    unittest.main()
