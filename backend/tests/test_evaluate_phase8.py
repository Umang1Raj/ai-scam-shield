import tempfile
import unittest
from pathlib import Path

from app.core.ai.base import AIAnalysisOutput, TemporaryProviderError
from benchmarks.evaluate_phase8 import evaluate_live


class _FlakyProvider:
    name = "gemini"

    def __init__(self, fail_indices: set[int] | None = None, interrupt_on: int | None = None) -> None:
        self.calls = 0
        self.fail_indices = fail_indices or set()
        self.interrupt_on = interrupt_on

    async def analyze(self, content: str, input_type: str, heuristic_notes: list[str]) -> AIAnalysisOutput:
        self.calls += 1
        if self.interrupt_on and self.calls == self.interrupt_on:
            raise KeyboardInterrupt()
        if self.calls in self.fail_indices:
            raise TemporaryProviderError("gemini", "transient")
        return AIAnalysisOutput(
            verdict="scam" if "OTP" in content or "PIN" in content else "safe",
            risk_score=85 if "OTP" in content or "PIN" in content else 10,
            summary="Mocked",
            evidence=[],
            recommended_actions=[],
        )


class TestEvaluatePhase8Checkpoint(unittest.IsolatedAsyncioTestCase):
    async def test_checkpoint_recovery_and_provider_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ckpt = Path(tmpdir) / "ckpt.json"

            # First run: interrupt on 3rd call, fail on 1st call
            p1 = _FlakyProvider(fail_indices={1}, interrupt_on=3)
            res1 = await evaluate_live(
                split="held_out",
                timeout_seconds=2.0,
                checkpoint_path=ckpt,
                resume=True,
                provider_override=p1,
            )
            self.assertTrue(res1["interrupted"])
            self.assertEqual(res1["gemini_only"]["evaluated"], 1)  # 2nd succeeded, 1st failed
            self.assertEqual(res1["gemini_only"]["provider_failures"], 1)
            self.assertTrue(ckpt.exists())

            # Second run: resumes and does NOT re-call the already completed 2nd message
            p2 = _FlakyProvider()
            res2 = await evaluate_live(
                split="held_out",
                timeout_seconds=2.0,
                checkpoint_path=ckpt,
                resume=True,
                provider_override=p2,
            )
            self.assertFalse(res2["interrupted"])
            self.assertEqual(res2["gemini_only"]["evaluated"], 60)
            self.assertEqual(res2["gemini_only"]["provider_failures"], 0)
            self.assertEqual(p2.calls, 59)  # 1 already completed, 59 remaining

    async def test_combined_overrides_false_safe_ai_when_deterministic_high_severity(self) -> None:
        class _AlwaysSafeAI:
            name = "gemini"

            async def analyze(self, content: str, input_type: str, heuristic_notes: list[str]) -> AIAnalysisOutput:
                return AIAnalysisOutput(
                    verdict="safe", risk_score=0, summary="Safe", evidence=[], recommended_actions=[]
                )

        with tempfile.TemporaryDirectory() as tmpdir:
            ckpt = Path(tmpdir) / "ckpt_override.json"
            res = await evaluate_live(
                split="held_out",
                timeout_seconds=2.0,
                checkpoint_path=ckpt,
                resume=False,
                provider_override=_AlwaysSafeAI(),
            )
            # Gemini-only says all 60 are safe (tp=0), but Combined catches deterministic high-severity scams (tp > 0)
            self.assertEqual(res["gemini_only"]["tp"], 0)
            self.assertGreater(res["combined"]["tp"], 0)


if __name__ == "__main__":
    unittest.main()
