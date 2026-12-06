import json
import tempfile
import unittest
from pathlib import Path

from benchmarks.export_adaption_dataset import (
    build_export_records,
    export_all,
    export_instruction_dataset,
    validate_records,
)


class TestExportAdaptionDataset(unittest.TestCase):
    def test_held_out_ids_never_exported(self) -> None:
        records, held_out_ids = build_export_records()
        exported_ids = {r["id"] for r in records}
        self.assertEqual(len(records), 160)
        self.assertEqual(len(held_out_ids), 160)
        self.assertTrue(exported_ids.isdisjoint(held_out_ids))

    def test_validation_and_export_files(self) -> None:
        records, _ = build_export_records()
        summary = validate_records(records)
        self.assertEqual(summary["missing_fields"], 0)
        self.assertEqual(summary["duplicate_messages"], 0)
        self.assertEqual(summary["secret_hits"], 0)
        self.assertEqual(summary["label_distribution"], {"scam": 80, "legitimate": 80})

        with tempfile.TemporaryDirectory() as tmpdir:
            res = export_all(Path(tmpdir))
            self.assertTrue(Path(res["jsonl_path"]).exists())
            self.assertTrue(Path(res["csv_path"]).exists())

    def test_instruction_export_preserves_labels_and_valid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            res = export_instruction_dataset(Path(tmpdir))
            self.assertEqual(res["total_exported"], 160)
            self.assertEqual(res["invalid_json"], 0)
            lines = Path(res["instruction_jsonl_path"]).read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 160)
            first = json.loads(lines[0])
            self.assertEqual(
                set(first.keys()),
                {"prompt", "message", "completion", "category", "message_type"},
            )
            comp = json.loads(first["completion"])
            self.assertIn(comp["label"], ("scam", "legitimate"))


if __name__ == "__main__":
    unittest.main()
