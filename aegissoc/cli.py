"""CLI entrypoint for AegisSOC: run Purple Team demo, Threat Hunt, or start SOC Dashboard."""

from __future__ import annotations

import argparse
import json

import uvicorn

from aegissoc.collectors.watcher import replay_jsonl
from aegissoc.hunting.hunter import ThreatHunter
from aegissoc.pipeline import AegisPipeline
from aegissoc.purple_team.simulator import PurpleTeamSimulator


def main() -> None:
    parser = argparse.ArgumentParser(description="AegisSOC — Blue Team SIEM, Detection & SOAR CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="Run Purple Team attack simulation and print SOC metrics")

    replay_p = sub.add_parser("replay", help="Replay a JSONL log file through the SIEM pipeline")
    replay_p.add_argument("--file", default="samples/attack_logs.jsonl", help="Path to JSONL file")

    hunt_p = sub.add_parser("hunt", help="Run a threat hunting query or playbook")
    hunt_p.add_argument("--keyword", default="", help="Search keyword")
    hunt_p.add_argument("--playbook", default="", help="Playbook name")

    serve_p = sub.add_parser("serve", help="Start the live SOC Web Dashboard")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8000)

    args = parser.parse_args()

    if args.command == "demo":
        pipeline = AegisPipeline()
        sim = PurpleTeamSimulator(pipeline)
        result = sim.run_all_scenarios()
        print(json.dumps(result, indent=2))
    elif args.command == "replay":
        pipeline = AegisPipeline()
        count = replay_jsonl(pipeline, args.file)
        print(json.dumps({"replayed_events": count, "metrics": pipeline.store.get_metrics()}, indent=2))
    elif args.command == "hunt":
        pipeline = AegisPipeline()
        hunter = ThreatHunter(pipeline.store)
        if args.playbook:
            print(json.dumps(hunter.run_playbook(args.playbook), indent=2))
        else:
            hits = hunter.ad_hoc_hunt(args.keyword)
            print(f"Found {len(hits)} matching events.")
            for e in hits[:10]:
                print(f"- [{e.source_type}] {e.host_name} ({e.src_ip}) -> {e.command_line or e.payload}")
    elif args.command == "serve":
        uvicorn.run("aegissoc.dashboard.app:app", host=args.host, port=args.port, reload=False)


if __name__ == "__main__":
    main()
