import unittest
from app.core.security.secret_redactor import SecretRedactor


class TestSecretRedactor(unittest.TestCase):
    def setUp(self) -> None:
        self.redactor = SecretRedactor()

    def test_redacts_api_keys_and_tokens(self) -> None:
        sample = (
            "Here is my stripe key sk_live_51AbcDef123456, "
            "AWS AKIAIOSFODNN7EXAMPLE, and GitHub ghp_1234567890abcdefghij123456."
        )
        result = self.redactor.redact(sample)
        self.assertEqual(result.redaction_count, 3)
        self.assertNotIn("sk_live_51AbcDef123456", result.redacted_text)
        self.assertNotIn("sk_live_", result.redacted_text)
        self.assertNotIn("56", result.redacted_text)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", result.redacted_text)
        self.assertNotIn("AKIA", result.redacted_text)
        self.assertNotIn("ghp_1234567890abcdefghij123456", result.redacted_text)
        self.assertIn("[REDACTED]", result.redacted_text)
        self.assertIn("API Secret Key", result.findings)
        self.assertIn("AWS Access Key", result.findings)
        self.assertIn("GitHub Token", result.findings)

    def test_redacts_password_assignments(self) -> None:
        sample = "login with password=MySuperSecret123!"
        result = self.redactor.redact(sample)
        self.assertEqual(result.redaction_count, 1)
        self.assertNotIn("MySuperSecret123!", result.redacted_text)
        self.assertIn("password=[REDACTED]", result.redacted_text)

    def test_clean_text_unchanged(self) -> None:
        sample = "Your package is out for delivery today."
        result = self.redactor.redact(sample)
        self.assertEqual(result.redaction_count, 0)
        self.assertEqual(result.redacted_text, sample)
        self.assertEqual(result.findings, [])

    def test_redacts_bearer_jwt_and_google_api_key(self) -> None:
        fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        fake_google = "AIzaSyDummyTestKey123456789012345678901"
        sample = f"Authorization: Bearer tok_fake_987654\nJWT: {fake_jwt}\nKey: {fake_google}"

        result = self.redactor.redact(sample)
        self.assertEqual(result.redaction_count, 3)
        self.assertNotIn("tok_fake_987654", result.redacted_text)
        self.assertNotIn(fake_jwt, result.redacted_text)
        self.assertNotIn(fake_google, result.redacted_text)
        self.assertIn("Bearer Token", result.findings)
        self.assertIn("JWT Token", result.findings)
        self.assertIn("Google API Key", result.findings)

    def test_redacts_multiline_and_multiple_secrets(self) -> None:
        sample = "Line 1: api_key=fake_val_1111\nLine 2: token: 'fake_val_2222'\nLine 3: pwd=fake_val_3333"
        result = self.redactor.redact(sample)
        self.assertEqual(result.redaction_count, 3)
        self.assertNotIn("fake_val_1111", result.redacted_text)
        self.assertNotIn("fake_val_2222", result.redacted_text)
        self.assertNotIn("fake_val_3333", result.redacted_text)

    def test_redacts_pem_private_key(self) -> None:
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA123456\n-----END RSA PRIVATE KEY-----"
        result = self.redactor.redact(f"key:\n{pem}")
        self.assertEqual(result.redaction_count, 1)
        self.assertNotIn("MIIEowIBAAKCAQEA123456", result.redacted_text)
        self.assertIn("PEM Private Key", result.findings)

    def test_redacts_truncated_pem_private_key(self) -> None:
        truncated_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw"
        result = self.redactor.redact(f"leaked:\n{truncated_pem}")
        self.assertEqual(result.redaction_count, 1)
        self.assertNotIn("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw", result.redacted_text)
        self.assertIn("PEM Private Key", result.findings)


if __name__ == "__main__":
    unittest.main()
