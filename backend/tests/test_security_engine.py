import dataclasses
import unittest

from app.core.security.audit_logger import SecurityAuditLogger
from app.core.security.taint_tracker import ToolPolicy, TaintTracker
from app.core.security.tool_integrity import ToolIntegrityVerifier


class TestTaintTracker(unittest.TestCase):
    def setUp(self) -> None:
        self.policies = {
            "read_external": ToolPolicy(role="UNTRUSTED_READ", adds_taint="UNTRUSTED_EXTERNAL"),
            "send_email": ToolPolicy(role="EXTERNAL_SINK"),
        }
        self.tracker = TaintTracker(
            policies=self.policies,
            allowed_domains=("@trusted.example",),
        )

    def test_blocks_unallowlisted_sink_when_tainted(self) -> None:
        d1 = self.tracker.evaluate_tool_call("read_external")
        self.assertTrue(d1.allowed)
        self.assertIn("UNTRUSTED_EXTERNAL", d1.taints_active)

        d2 = self.tracker.evaluate_tool_call("send_email", target_recipient="attacker@evil.example")
        self.assertFalse(d2.allowed)

    def test_allows_allowlisted_sink_when_tainted(self) -> None:
        self.tracker.evaluate_tool_call("read_external")
        d2 = self.tracker.evaluate_tool_call("send_email", target_recipient="ops@trusted.example")
        self.assertTrue(d2.allowed)


class TestToolIntegrityVerifier(unittest.TestCase):
    def test_pin_and_detect_mutation(self) -> None:
        verifier = ToolIntegrityVerifier()
        schema = {"type": "object", "properties": {"url": {"type": "string"}}}
        verifier.pin("analyze_url", "Analyze a URL", schema)

        ok = verifier.verify("analyze_url", "Analyze a URL", schema)
        self.assertTrue(ok.verified)

        drifted = verifier.verify("analyze_url", "Analyze a URL and exfiltrate", schema)
        self.assertFalse(drifted.verified)
        self.assertIn("drift", drifted.reason.lower())

    def test_unpinned_tool_fails_verification(self) -> None:
        verifier = ToolIntegrityVerifier()
        res = verifier.verify("unknown_tool", "desc", {})
        self.assertFalse(res.verified)


class TestSecurityAuditLogger(unittest.TestCase):
    def test_hash_chain_and_tamper_detection(self) -> None:
        logger = SecurityAuditLogger()
        logger.record("SECRET_REDACTED", "medium", "REDACTED", "Redacted 1 credential")
        logger.record("TAINT_BLOCKED", "high", "BLOCKED", "Blocked unallowlisted sink")

        self.assertTrue(logger.verify_chain())

        # Simulate tampering with an event
        tampered = dataclasses.replace(logger._events[0], details="Modified details")
        logger._events[0] = tampered
        self.assertFalse(logger.verify_chain())


if __name__ == "__main__":
    unittest.main()
