#!/usr/bin/env python3
"""Measure dispatch-to-paint delays from one Edda process's EDDA_TRACE_FRAMES log."""

import argparse
import json
import math
import re
import sys
from contextlib import nullcontext

EVENT = re.compile(r"^edda-frame (\d+)us (key_batch|publish|paint)\b(.*)$")
METRIC = re.compile(r"\b(gen|key_us|failed_rows)=(\d+)\b")


def distribution(samples):
    """Report nearest-rank percentiles. Use null for an unavailable result."""
    if not samples:
        return None
    samples = sorted(samples)
    return {
        label: samples[math.ceil(len(samples) * fraction) - 1]
        for label, fraction in (("p50", 0.50), ("p95", 0.95), ("p99", 0.99), ("max", 1))
    }


def analyze(lines):
    pending = {}
    dispatch, draw, total = [], [], []
    batches = failures = 0
    for line in lines:
        match = EVENT.match(line)
        if not match:
            continue
        stamp, action, fields = match.groups()
        if action == "key_batch":
            batches += 1
            continue
        values = {name: int(n) for name, n in METRIC.findall(fields)}
        generation = values.get("gen")
        if generation is None:
            continue
        if action == "publish":
            if "key_us" in values:
                pending[generation] = (int(stamp), values["key_us"])
            continue
        if generation not in pending or "failed_rows" not in values:
            continue
        if values["failed_rows"]:
            failures += 1
            continue
        published, key_us = pending[generation]
        paint_us = int(stamp) - published
        if paint_us < 0:
            continue
        # The same generation can be repainted on focus/cursor changes.
        del pending[generation]
        dispatch.append(key_us)
        draw.append(paint_us)
        total.append(key_us + paint_us)

    return {
        "input_batches": batches,
        "matched_paints": len(total),
        "published_without_paint": len(pending),
        "failed_paint_attempts": failures,
        "dispatch_to_publish_us": distribution(dispatch),
        "publish_to_paint_us": distribution(draw),
        "dispatch_to_paint_us": distribution(total),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", help="trace file or - for standard input")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()
    source = nullcontext(sys.stdin) if args.log == "-" else open(args.log, encoding="utf-8", errors="replace")
    with source as stream:
        result = analyze(stream)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"{result['input_batches']} input batches, {result['matched_paints']} matched paints, "
              f"{result['published_without_paint']} published without a matching paint, "
              f"{result['failed_paint_attempts']} failed paint attempts")
        for stage, stats in result.items():
            if stage.endswith("_us") and stats:
                values = "  ".join(f"{key} {us / 1000:.3f}" for key, us in stats.items())
                print(f"{stage[:-3].replace('_', ' '):>22}  {values} ms")
    if result["matched_paints"] == 0:
        print("No matching input and paint. Record one window with EDDA_TRACE_FRAMES=1.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
