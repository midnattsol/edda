"""Regression tests for the frame trace reader."""

import unittest
from input_latency import analyze, distribution


class LatencyTests(unittest.TestCase):
    def test_only_first_successful_paint_for_the_same_generation_counts(self):
        result = analyze("""unrelated
edda-frame 100us key_batch
edda-frame 300us hold gen=1
edda-frame 400us publish gen=2 bytes=1 key_us=300
edda-frame 450us paint pane=1 gen=2 failed_rows=1
edda-frame 510us paint pane=2 gen=1 failed_rows=0
edda-frame 550us paint pane=1 gen=2 failed_rows=0
edda-frame 700us paint pane=1 gen=2 failed_rows=0
edda-frame 850us key_batch
edda-frame 940us publish gen=3 key_us=90
edda-frame 945us publish gen=4
edda-frame 950us paint pane=1 gen=4 failed_rows=0""".splitlines())
        self.assertEqual(result["input_batches"], 2)
        self.assertEqual(result["matched_paints"], 1)
        self.assertEqual(result["published_without_paint"], 1)
        self.assertEqual(result["failed_paint_attempts"], 1)
        self.assertEqual(result["dispatch_to_publish_us"]["p50"], 300)
        self.assertEqual(result["publish_to_paint_us"]["p50"], 150)
        self.assertEqual(result["dispatch_to_paint_us"]["p50"], 450)

    def test_no_samples_do_not_look_like_zero_latency(self):
        trace = ["edda-frame 1us publish gen=4 key_us=19", "edda-frame 9us paint gen=4"]
        self.assertIsNone(analyze(trace)["dispatch_to_paint_us"])
        self.assertEqual(distribution(range(100, 0, -1)), dict(p50=50, p95=95, p99=99, max=100))


if __name__ == "__main__":
    unittest.main()
