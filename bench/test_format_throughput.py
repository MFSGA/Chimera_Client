import json
import tempfile
import unittest
from pathlib import Path

from format_throughput import render_placeholder, render_throughput


class ThroughputReportTests(unittest.TestCase):
    def test_mixed_versions_keep_run_order_and_summary(self):
        row = dict(label="vless-tcp", runs=3, upload_mbps=4, download_mbps=5,
                   upload_stdev_mbps=3.1, total_bytes=524288)
        detailed = dict(row, upload_samples_mbps=[8, 2, 4],
                        download_samples_mbps=[5, 7, 3])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "results.jsonl"
            path.write_text(json.dumps(row) + "\n" + json.dumps(detailed), encoding="utf-8")
            report = render_throughput(path)
        self.assertIn("| 0.5 MiB | 3 | 4.0 +/- 3.1 | 5.0 |", report)
        self.assertIn("| 4.0 +/- 3.1 [8.0, 2.0, 4.0] | 5.0 [5.0, 7.0, 3.0] |", report)

    def test_missing_file_does_not_claim_tests_passed(self):
        self.assertIn("No throughput result file", render_placeholder())
