"""
Export approved dev/training examples from AI Scam Shield benchmarks
for Adaption Labs integration (JSONL + CSV).
Never exports held_out evaluation examples.
"""

import csv
import json
from collections import Counter
from pathlib import Path

from app.core.security.secret_redactor import SecretRedactor
from benchmarks.dataset import BENCHMARK_DATASET
from benchmarks.realistic_dataset import REALISTIC_DATASET

EXPORT_DIR = Path(__file__).resolve().parent / "exports"
REQUIRED_FIELDS = ("message", "label", "category", "message_type", "explanation")
INSTRUCTION_FIELDS = ("prompt", "message", "completion", "category", "message_type")
CLASSIFICATION_PROMPT = (
    "Classify the message as 'scam' or 'legitimate' and return valid JSON with "
    "keys: label, category, explanation."
)


def build_export_records() -> tuple[list[dict[str, str]], set[str]]:
    """Collect only split == 'dev' records and return (records, held_out_ids)."""
    records: list[dict[str, str]] = []
    held_out_ids: set[str] = set()
    exported_ids: set[str] = set()

    for s in BENCHMARK_DATASET:
        if s.split != "dev":
            held_out_ids.add(s.id)
            continue
        exported_ids.add(s.id)
        records.append(
            {
                "id": s.id,
                "message": s.content,
                "label": s.label,
                "category": s.category,
                "message_type": "message",
                "explanation": s.explanation,
            }
        )

    for s in REALISTIC_DATASET:
        if s.split != "dev":
            held_out_ids.add(s.id)
            continue
        exported_ids.add(s.id)
        records.append(
            {
                "id": s.id,
                "message": s.content,
                "label": s.label,
                "category": s.category,
                "message_type": s.message_type,
                "explanation": s.explanation,
            }
        )

    assert not (exported_ids & held_out_ids), "Held-out ID leaked into export!"
    return records, held_out_ids


def validate_records(records: list[dict[str, str]]) -> dict:
    """Validate missing values, duplicates, secrets, and class/category balance."""
    redactor = SecretRedactor()
    seen_messages: set[str] = set()
    duplicates = 0
    missing_fields = 0
    secret_hits = 0

    for rec in records:
        for field in REQUIRED_FIELDS:
            if not str(rec.get(field, "")).strip():
                missing_fields += 1
        msg = rec["message"]
        if msg in seen_messages:
            duplicates += 1
        seen_messages.add(msg)
        if redactor.redact(msg).redaction_count > 0:
            secret_hits += 1

    label_counts = dict(Counter(r["label"] for r in records))
    category_counts = dict(Counter(r["category"] for r in records))

    return {
        "total_exported": len(records),
        "missing_fields": missing_fields,
        "duplicate_messages": duplicates,
        "secret_hits": secret_hits,
        "label_distribution": label_counts,
        "category_distribution": category_counts,
    }


def export_all(output_dir: Path = EXPORT_DIR) -> dict:
    records, _ = build_export_records()
    summary = validate_records(records)

    output_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = output_dir / "adaption_train.jsonl"
    csv_path = output_dir / "adaption_train.csv"

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in records:
            row = {k: rec[k] for k in REQUIRED_FIELDS}
            jf.write(json.dumps(row, ensure_ascii=False) + "\n")

    with csv_path.open("w", encoding="utf-8", newline="") as cf:
        writer = csv.DictWriter(cf, fieldnames=list(REQUIRED_FIELDS))
        writer.writeheader()
        for rec in records:
            writer.writerow({k: rec[k] for k in REQUIRED_FIELDS})

    summary["jsonl_path"] = str(jsonl_path)
    summary["csv_path"] = str(csv_path)
    return summary


def export_instruction_dataset(output_dir: Path = EXPORT_DIR) -> dict:
    """Export Adaption Adaptive Data instruction format (JSONL + CSV)."""
    records, _ = build_export_records()
    base_summary = validate_records(records)

    output_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = output_dir / "adaption_instruction_train.jsonl"
    csv_path = output_dir / "adaption_instruction_train.csv"

    instruction_rows: list[dict[str, str]] = []
    invalid_json = 0
    for rec in records:
        completion_obj = {
            "label": rec["label"],
            "category": rec["category"],
            "explanation": rec["explanation"],
        }
        completion_str = json.dumps(completion_obj, ensure_ascii=False)
        try:
            parsed = json.loads(completion_str)
            assert parsed["label"] == rec["label"]
        except Exception:
            invalid_json += 1
        instruction_rows.append(
            {
                "prompt": CLASSIFICATION_PROMPT,
                "message": rec["message"],
                "completion": completion_str,
                "category": rec["category"],
                "message_type": rec["message_type"],
            }
        )

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for row in instruction_rows:
            jf.write(json.dumps(row, ensure_ascii=False) + "\n")

    with csv_path.open("w", encoding="utf-8", newline="") as cf:
        writer = csv.DictWriter(cf, fieldnames=list(INSTRUCTION_FIELDS))
        writer.writeheader()
        for row in instruction_rows:
            writer.writerow(row)

    return {
        **base_summary,
        "invalid_json": invalid_json,
        "instruction_jsonl_path": str(jsonl_path),
        "instruction_csv_path": str(csv_path),
    }


if __name__ == "__main__":
    print(json.dumps({"standard": export_all(), "instruction": export_instruction_dataset()}, indent=2))
