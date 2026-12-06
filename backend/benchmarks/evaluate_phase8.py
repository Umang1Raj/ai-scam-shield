"""
Phase 8 System Evaluation Harness (Step 8B).
Supports:
  - Configuration 1: Deterministic only (default)
  - Configuration 2 & 3: Live Gemini-only & Combined (with --live flag),
    featuring progress output, per-request timeout, JSON checkpointing/resume,
    and graceful Ctrl+C handling.
"""

import argparse
import asyncio
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from app.config import get_settings
from app.core.ai.base import AIAnalysisOutput, AIProviderError
from app.core.ai.gemini_provider import GeminiProvider
from app.core.risk.engine import RiskAssessmentEngine
from app.core.scam_engine.message_analyzer import MessageHeuristicAnalyzer
from app.core.scam_engine.schemas import RedactionSummary
from app.core.scam_engine.url_analyzer import URLHeuristicAnalyzer
from app.core.security.secret_redactor import SecretRedactor
from benchmarks.realistic_dataset import REALISTIC_DATASET, RealisticSample

DEFAULT_CHECKPOINT_PATH = Path(__file__).resolve().parent / ".phase8_checkpoint.json"


def _compute_metrics(
    results: list[tuple[RealisticSample, bool]],
    failures: int = 0,
) -> dict:
    tp = fp = tn = fn = 0
    cat_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"correct": 0, "total": 0})
    for sample, pred_scam in results:
        actual = sample.label == "scam"
        cat_stats[sample.category]["total"] += 1
        if pred_scam == actual:
            cat_stats[sample.category]["correct"] += 1
        if actual and pred_scam:
            tp += 1
        elif not actual and pred_scam:
            fp += 1
        elif not actual and not pred_scam:
            tn += 1
        else:
            fn += 1

    total = len(results)
    acc = (tp + tn) / total if total else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "evaluated": total,
        "provider_failures": failures,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fp / (fp + tn), 4) if (fp + tn) else 0.0,
        "fnr": round(fn / (fn + tp), 4) if (fn + tp) else 0.0,
        "categories": dict(cat_stats),
    }


def evaluate_deterministic(split: str = "all") -> dict:
    msg_analyzer = MessageHeuristicAnalyzer()
    url_analyzer = URLHeuristicAnalyzer()
    risk_engine = RiskAssessmentEngine()
    neutral_ai = AIAnalysisOutput(
        verdict="safe", risk_score=0, summary="Deterministic eval", evidence=[], recommended_actions=[]
    )
    samples = [s for s in REALISTIC_DATASET if split == "all" or s.split == split]
    outcomes: list[tuple[RealisticSample, bool]] = []
    for s in samples:
        findings = msg_analyzer.analyze(s.content)
        for u in msg_analyzer.extract_urls(s.content):
            findings.extend(url_analyzer.analyze(u))
        res = risk_engine.assess(neutral_ai, findings, RedactionSummary(), "deterministic-only")
        outcomes.append((s, res.verdict in ("suspicious", "scam")))
    return _compute_metrics(outcomes)


def _load_checkpoint(path: Path) -> dict:
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("completed", {})
                data.setdefault("failed", {})
                return data
        except (OSError, ValueError):
            pass
    return {"completed": {}, "failed": {}}


def _save_checkpoint(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2), encoding="utf-8")


async def evaluate_live(
    split: str = "held_out",
    timeout_seconds: float = 25.0,
    checkpoint_path: Path = DEFAULT_CHECKPOINT_PATH,
    resume: bool = True,
    provider_override: object | None = None,
) -> dict:
    settings = get_settings()
    if provider_override is None:
        if not settings.GEMINI_API_KEY:
            return {"status": "unavailable", "reason": "GEMINI_API_KEY not configured"}
        provider = GeminiProvider(api_key=settings.GEMINI_API_KEY, model=settings.GEMINI_MODEL)
    else:
        provider = provider_override  # type: ignore[assignment]

    redactor = SecretRedactor()
    msg_analyzer = MessageHeuristicAnalyzer()
    url_analyzer = URLHeuristicAnalyzer()
    risk_engine = RiskAssessmentEngine()

    samples = [s for s in REALISTIC_DATASET if split == "all" or s.split == split]
    state = _load_checkpoint(checkpoint_path) if resume else {"completed": {}, "failed": {}}
    interrupted = False

    total_count = len(samples)
    try:
        for idx, s in enumerate(samples, start=1):
            if s.id in state["completed"]:
                print(f"{idx}/{total_count} completed (resumed) [{s.id}]", flush=True)
                continue

            red = redactor.redact(s.content)
            findings = msg_analyzer.analyze(red.redacted_text)
            for u in msg_analyzer.extract_urls(red.redacted_text):
                findings.extend(url_analyzer.analyze(u))
            notes = [f"[{f.severity.upper()}] {f.code}: {f.description}" for f in findings]

            try:
                ai_out = await asyncio.wait_for(
                    provider.analyze(red.redacted_text, s.message_type, notes),
                    timeout=timeout_seconds,
                )
                res = risk_engine.assess(
                    ai_out,
                    findings,
                    RedactionSummary(redaction_count=red.redaction_count, detected_types=red.findings),
                    getattr(provider, "name", "gemini"),
                )
                state["completed"][s.id] = {
                    "ai_verdict": ai_out.verdict,
                    "ai_risk_score": ai_out.risk_score,
                    "combined_verdict": res.verdict,
                    "combined_risk_score": res.risk_score,
                }
                state["failed"].pop(s.id, None)
                print(
                    f"{idx}/{total_count} completed [Gemini-only + Combined] ({s.id})",
                    flush=True,
                )
            except (AIProviderError, asyncio.TimeoutError, TimeoutError) as exc:
                state["failed"][s.id] = type(exc).__name__
                print(
                    f"{idx}/{total_count} failed ({type(exc).__name__}) [{s.id}]",
                    flush=True,
                )
            finally:
                _save_checkpoint(checkpoint_path, state)
    except (KeyboardInterrupt, asyncio.CancelledError):
        interrupted = True
        _save_checkpoint(checkpoint_path, state)
        print("\nInterrupted; checkpoint saved.", flush=True)

    sample_by_id = {s.id: s for s in samples}
    ai_only: list[tuple[RealisticSample, bool]] = []
    combined: list[tuple[RealisticSample, bool]] = []
    for sid, entry in state["completed"].items():
        if sid in sample_by_id:
            s = sample_by_id[sid]
            ai_only.append((s, entry["ai_verdict"] in ("suspicious", "scam")))
            combined.append((s, entry["combined_verdict"] in ("suspicious", "scam")))

    failures = len([sid for sid in state["failed"] if sid in sample_by_id])
    return {
        "model": settings.GEMINI_MODEL,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "interrupted": interrupted,
        "skipped_or_failed_ids": sorted(sid for sid in state["failed"] if sid in sample_by_id),
        "gemini_only": _compute_metrics(ai_only, failures=failures),
        "combined": _compute_metrics(combined, failures=failures),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true", help="Run live Gemini evaluation")
    parser.add_argument("--split", default="all", choices=["all", "dev", "held_out"])
    parser.add_argument("--timeout", type=float, default=25.0, help="Per-request timeout in seconds")
    parser.add_argument("--checkpoint", type=Path, default=DEFAULT_CHECKPOINT_PATH)
    parser.add_argument("--no-resume", action="store_true", help="Start fresh without checkpoint")
    args = parser.parse_args()

    report: dict = {
        "dataset_size": len(REALISTIC_DATASET),
        "split": args.split,
        "deterministic_only": evaluate_deterministic(args.split),
    }
    if args.live:
        try:
            report["live_evaluation"] = asyncio.run(
                evaluate_live(
                    split=args.split,
                    timeout_seconds=args.timeout,
                    checkpoint_path=args.checkpoint,
                    resume=not args.no_resume,
                )
            )
        except KeyboardInterrupt:
            report["live_evaluation"] = {"status": "interrupted", "checkpoint": str(args.checkpoint)}
    else:
        report["live_evaluation"] = {"status": "skipped", "reason": "Run with --live to call Gemini"}
    print(json.dumps(report, indent=2))
