"""Command-line entry point."""

import argparse
import json
from pathlib import Path

import networkx as nx

from cloudthreat import __version__
from cloudthreat.graph.build import build_graph
from cloudthreat.parsers.terraform_hcl import parse_dir


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudthreat",
        description="Verified attack paths and validated detections from Azure Terraform.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")
    scan = sub.add_parser(
        "scan", help="parse a Terraform directory, print inventory and attack graph as JSON"
    )
    scan.add_argument("path", type=Path, help="directory containing *.tf files")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        if not args.path.is_dir():
            parser.error(f"not a directory: {args.path}")
        inv = parse_dir(args.path)
        graph = nx.node_link_data(build_graph(inv), edges="edges")
        print(json.dumps({"inventory": inv.model_dump(mode="json"), "graph": graph}, indent=2))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
