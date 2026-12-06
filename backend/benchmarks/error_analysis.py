"""
False Positive & False Negative Error Analysis Tool (Step 8D).
"""

from app.core.ai.base import AIAnalysisOutput
from app.core.risk.engine import RiskAssessmentEngine
from app.core.scam_engine.message_analyzer import MessageHeuristicAnalyzer
from app.core.scam_engine.schemas import RedactionSummary
from app.core.scam_engine.url_analyzer import URLHeuristicAnalyzer
from benchmarks.realistic_dataset import REALISTIC_DATASET


def generate_error_report() -> str:
    msg_analyzer = MessageHeuristicAnalyzer()
    url_analyzer = URLHeuristicAnalyzer()
    risk_engine = RiskAssessmentEngine()
    neutral_ai = AIAnalysisOutput(
        verdict="safe", risk_score=0, summary="Deterministic eval", evidence=[], recommended_actions=[]
    )

    fps: list[str] = []
    fns: list[str] = []

    for s in REALISTIC_DATASET:
        findings = msg_analyzer.analyze(s.content)
        for u in msg_analyzer.extract_urls(s.content):
            findings.extend(url_analyzer.analyze(u))
        res = risk_engine.assess(neutral_ai, findings, RedactionSummary(), "deterministic-only")
        pred_scam = res.verdict in ("suspicious", "scam")

        if s.label == "legitimate" and pred_scam:
            codes = ", ".join(f.code for f in findings) or "none"
            fps.append(f"- **{s.id}** (`{s.category}`): score={res.risk_score}, verdict={res.verdict}, findings=[{codes}]")
        elif s.label == "scam" and not pred_scam:
            codes = ", ".join(f.code for f in findings) or "none"
            fns.append(f"- **{s.id}** (`{s.category}`): score={res.risk_score}, verdict={res.verdict}, findings=[{codes}] — {s.explanation}")

    lines = [
        "# Phase 8 Deterministic Error Analysis",
        f"- Total samples: {len(REALISTIC_DATASET)}",
        f"- False Positives: {len(fps)}",
        f"- False Negatives: {len(fns)}",
        "",
        "## False Positives",
        *(fps or ["- None"]),
        "",
        "## False Negatives",
        *(fns or ["- None"]),
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    print(generate_error_report())
