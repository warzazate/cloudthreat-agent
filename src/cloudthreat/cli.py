"""Command-line entry point."""

import argparse
import json
import sys
from pathlib import Path

import networkx as nx

from cloudthreat import __version__
from cloudthreat.agent.loop import DEFAULT_MODEL, cached, ollama_chat, run_agent
from cloudthreat.agent.tools import Toolbox
from cloudthreat.graph.build import attach_findings, build_graph, role_warnings
from cloudthreat.parsers.terraform_hcl import parse_dir
from cloudthreat.paths import find_chains, prioritize
from cloudthreat.remediate import remediate, stride
from cloudthreat.rules import find_paths
from cloudthreat.scanners import run_scanners


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudthreat",
        description="Verified attack paths and validated detections from Azure Terraform.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")
    scan = sub.add_parser(
        "scan",
        help="parse a Terraform directory, print graph, attack paths and findings as JSON",
    )
    scan.add_argument("path", type=Path, help="directory containing *.tf files")
    scan.add_argument("--skip-scanners", action="store_true", help="do not run Checkov and Trivy")
    scan.add_argument(
        "--agent", action="store_true", help="let the local LLM look for more paths (slow)"
    )
    scan.add_argument("--model", default=DEFAULT_MODEL, help="Ollama model for --agent")
    scan.add_argument("--max-turns", type=int, default=12, help="agent turns at most")
    scan.add_argument(
        "--cache-dir",
        type=Path,
        default=Path.home() / ".cache" / "cloudthreat" / "llm",
        help="replay identical LLM requests from this directory",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        if not args.path.is_dir():
            parser.error(f"not a directory: {args.path}")
        inv = parse_dir(args.path)
        graph = build_graph(inv)
        findings, warnings = ([], []) if args.skip_scanners else run_scanners(args.path)
        parser_warnings = [u for u in inv.unresolved if u.startswith("parser: ")]
        warnings = parser_warnings + role_warnings(inv) + warnings
        unattached = attach_findings(graph, findings)
        for w in warnings:
            print(f"warning: {w}", file=sys.stderr)
        links = find_paths(graph)
        chains = find_chains(graph, links)
        out = {
            "inventory": inv.model_dump(mode="json"),
            "graph": nx.node_link_data(graph, edges="edges"),
            "attack_paths": [c.model_dump(mode="json") for c in chains],
            "escalation_links": [p.model_dump(mode="json") for p in links],
            "findings": [f.model_dump(mode="json") for f in prioritize(findings, chains)],
            "unattached_findings": len(unattached),
            "warnings": warnings,
            "stride": [t.model_dump(mode="json") for t in stride(chains)],
            "remediations": [
                f.model_dump(mode="json") for f in remediate(args.path, inv, graph, chains)
            ],
        }
        if args.agent:  # off by default: minutes on CPU, needs a local Ollama
            tb = Toolbox(args.path, inv, graph, findings)
            chat = cached(ollama_chat(args.model), args.cache_dir, args.model)
            out["agent"] = run_agent(tb, chat, args.model, args.max_turns).model_dump(mode="json")
        print(json.dumps(out, indent=2))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
