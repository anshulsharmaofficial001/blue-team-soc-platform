"""Real-time log file tailer and JSONL replay engine for live sensors."""

from __future__ import annotations

import json
import time
from pathlib import Path

from aegissoc.pipeline import AegisPipeline


def replay_jsonl(pipeline: AegisPipeline, file_path: str | Path) -> int:
    """Replay a JSONL log file (each line: {'source_type': ..., 'raw_log': ...}) through the pipeline."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")

    count = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        record = json.loads(line)
        pipeline.ingest(record.get("source_type", "custom"), record.get("raw_log", record))
        count += 1
    return count


def tail_file(pipeline: AegisPipeline, file_path: str | Path, source_type: str, poll_interval: float = 0.5) -> None:
    """Continuously tail a live log file (e.g., Suricata eve.json or Cowrie json) and ingest new lines."""
    path = Path(file_path)
    with path.open("r", encoding="utf-8") as fh:
        fh.seek(0, 2)
        while True:
            line = fh.readline()
            if not line:
                time.sleep(poll_interval)
                continue
            stripped = line.strip()
            if not stripped:
                continue
            try:
                raw = json.loads(stripped)
            except json.JSONDecodeError:
                raw = stripped
            pipeline.ingest(source_type, raw)
