import unittest
from app.core.scam_engine.url_analyzer import URLHeuristicAnalyzer


class TestURLHeuristicAnalyzer(unittest.TestCase):
    def setUp(self) -> None:
        self.analyzer = URLHeuristicAnalyzer()

    def test_detects_ssrf_internal_ip(self) -> None:
        findings = self.analyzer.analyze("http://127.0.0.1:8080/admin")
        codes = {f.code for f in findings}
        self.assertIn("SSRF_INTERNAL_IP", codes)

    def test_detects_punycode_and_suspicious_tld(self) -> None:
        findings = self.analyzer.analyze("https://xn--pypal-4ve.xyz/login")
        codes = {f.code for f in findings}
        self.assertIn("PUNYCODE_DOMAIN", codes)
        self.assertIn("SUSPICIOUS_TLD", codes)

    def test_detects_userinfo_and_shortener(self) -> None:
        findings = self.analyzer.analyze("https://user@bit.ly/3xYz")
        codes = {f.code for f in findings}
        self.assertIn("USERINFO_IN_URL", codes)
        self.assertIn("URL_SHORTENER", codes)

    def test_clean_domain_has_no_findings(self) -> None:
        findings = self.analyzer.analyze("https://example.com/account")
        self.assertEqual(findings, [])

    def test_detects_ipv6_loopback_and_cloud_metadata(self) -> None:
        for url in ("http://[::1]", "http://169.254.169.254/latest/meta-data/"):
            findings = self.analyzer.analyze(url)
            codes = {f.code for f in findings}
            self.assertIn("SSRF_INTERNAL_IP", codes)

    def test_detects_dangerous_schemes(self) -> None:
        for url in (
            "ftp://evil.example/payload",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:alert(1)",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "sms:+1234567890",
            "intent://scan/#Intent;end",
            "about:blank",
        ):
            findings = self.analyzer.analyze(url)
            unsafe = [f for f in findings if f.code == "UNSAFE_SCHEME"]
            self.assertTrue(len(unsafe) >= 1, msg=f"Expected UNSAFE_SCHEME for {url}")
            self.assertEqual(unsafe[0].severity, "high")

    def test_mailto_and_tel_flagged_as_low_severity(self) -> None:
        for url in ("mailto:support@example.com", "tel:+1234567890"):
            findings = self.analyzer.analyze(url)
            unsafe = [f for f in findings if f.code == "UNSAFE_SCHEME"]
            self.assertEqual(len(unsafe), 1)
            self.assertEqual(unsafe[0].severity, "low")

    def test_ipv4_mapped_ipv6_ssrf_and_public(self) -> None:
        for url in ("http://[::ffff:127.0.0.1]/admin", "http://[::ffff:10.0.0.1]/internal"):
            findings = self.analyzer.analyze(url)
            self.assertIn("SSRF_INTERNAL_IP", {f.code for f in findings})

        pub_findings = self.analyzer.analyze("http://[::ffff:8.8.8.8]/dns")
        self.assertIn("RAW_IP_HOST", {f.code for f in pub_findings})

    def test_scheme_less_domain_and_valid_port_allowed(self) -> None:
        self.assertEqual(self.analyzer.analyze("example.com/login"), [])
        self.assertEqual(self.analyzer.analyze("example.com:8080/login"), [])
        self.assertEqual(self.analyzer.analyze("https://example.com:443/account"), [])

    def test_detects_invalid_and_out_of_range_ports(self) -> None:
        for url in ("http://example.com:abc/login", "http://example.com:99999/login"):
            findings = self.analyzer.analyze(url)
            codes = {f.code for f in findings}
            self.assertIn("INVALID_URL", codes)

    def test_detects_malformed_ipv6_url(self) -> None:
        findings = self.analyzer.analyze("http://[::1")
        codes = {f.code for f in findings}
        self.assertIn("INVALID_URL", codes)


if __name__ == "__main__":
    unittest.main()
