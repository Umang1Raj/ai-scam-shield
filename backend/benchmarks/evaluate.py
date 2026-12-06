"""
Deterministic evaluation harness for AI Scam Shield (Phase 7).
Evaluates MessageHeuristicAnalyzer + URLHeuristicAnalyzer + RiskAssessmentEngine
(with ai_score=0) on the held-out 100-message benchmark.
"""

from collections import defaultdict
from app.core.ai.base import AIAnalysisOutput
from app.core.risk.engine import RiskAssessmentEngine
from app.core.scam_engine.message_analyzer import MessageHeuristicAnalyzer
from app.core.scam_engine.schemas import RedactionSummary
from app.core.scam_engine.url_analyzer import URLHeuristicAnalyzer
from benchmarks.dataset import BENCHMARK_DATASET


def evaluate_held_out() -> dict:
    msg_analyzer = MessageHeuristicAnalyzer()
    url_analyzer = URLHeuristicAnalyzer()
    risk_engine = RiskAssessmentEngine()

    held_out = [s for s in BENCHMARK_DATASET if s.split == "held_out"]
    tp = fp = tn = fn = 0
    cat_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"correct": 0, "total": 0})
    missed_examples: list[tuple[str, str]] = []
    fp_examples: list[tuple[str, str]] = []

    neutral_ai = AIAnalysisOutput(
        verdict="safe", risk_score=0, summary="Deterministic eval", evidence=[], recommended_actions=[]
    )

    for sample in held_out:
        findings = msg_analyzer.analyze(sample.content)
        for url in msg_analyzer.extract_urls(sample.content):
            findings.extend(url_analyzer.analyze(url))

        res = risk_engine.assess(neutral_ai, findings, RedactionSummary(), "deterministic-eval")
        predicted_scam = res.verdict in ("suspicious", "scam")
        actual_scam = sample.label == "scam"

        cat_stats[sample.category]["total"] += 1
        if predicted_scam == actual_scam:
            cat_stats[sample.category]["correct"] += 1

        if actual_scam and predicted_scam:
            tp += 1
        elif not actual_scam and predicted_scam:
            fp += 1
            fp_examples.append((sample.id, sample.content))
        elif not actual_scam and not predicted_scam:
            tn += 1
        else:
            fn += 1
            missed_examples.append((sample.id, sample.content))

    total = len(held_out)
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    return {
        "total": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "categories": dict(cat_stats),
        "missed_examples": missed_examples[:5],
        "fp_examples": fp_examples[:5],
    }


if __name__ == "__main__":
    import json
    print(json.dumps(evaluate_held_out(), indent=2))
