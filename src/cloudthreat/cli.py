"""Command-line entry point."""

import argparse
import json
import sys
from pathlib import Path

import networkx as nx

from cloudthreat import __version__
from cloudthreat.agent.loop import (
    DEFAULT_MODEL,
    cached,
    judge_candidates,
    ollama_chat,
    run_agent,
)
from cloudthreat.agent.tools import Toolbox, data_operations, operation_docs
from cloudthreat.detections.catalog import SPECS
from cloudthreat.detections.sigma import hypothesis_rule, scoped_detections, template, verify
from cloudthreat.graph.build import attach_findings, build_graph, role_warnings
from cloudthreat.models import Inventory
from cloudthreat.parsers.terraform_hcl import parse_dir
from cloudthreat.parsers.terraform_plan import parse_with_plan
from cloudthreat.paths import find_chains, prioritize
from cloudthreat.remediate import remediate, stride
from cloudthreat.report.markdown import to_markdown
from cloudthreat.report.sarif import to_sarif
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
        "--plan",
        type=Path,
        help="plan JSON (terraform show -json, or terraform test -json -verbose with mocks): "
        "instances and resolved values from the plan, references from the code",
    )
    scan.add_argument(
        "--agent", action="store_true", help="let the local LLM look for more paths (slow)"
    )
    scan.add_argument(
        "--judge",
        action="store_true",
        help="the local LLM judges what the rules miss, a Sigma rule per hit (slow)",
    )
    scan.add_argument(
        "--perms-docs",
        type=Path,
        help="azure-docs articles/role-based-access-control/permissions (needed by --judge)",
    )
    scan.add_argument("--reason", action="store_true", help="--judge: free reasoning answer")
    scan.add_argument("--model", default=DEFAULT_MODEL, help="Ollama model for --agent/--judge")
    scan.add_argument("--max-turns", type=int, default=12, help="agent turns at most")
    scan.add_argument(
        "--cache-dir",
        type=Path,
        default=Path.home() / ".cache" / "cloudthreat" / "llm",
        help="replay identical LLM requests from this directory",
    )
    report = sub.add_parser("report", help="turn the JSON of `cloudthreat scan` into md or sarif")
    report.add_argument("scan", type=Path, help="JSON written by cloudthreat scan")
    report.add_argument("--format", choices=["md", "sarif", "json"], default="md")
    report.add_argument(
        "--source",
        type=Path,
        help="directory that was scanned (sarif: line numbers; run from the repository root)",
    )
    sigma = sub.add_parser("sigma", help="Sigma rule per escalation rule (template, no LLM)")
    sigma.add_argument("--rule", action="append", help="rule id, e.g. R10 (repeatable)")
    sigma.add_argument("--kql", action="store_true", help="add the KQL conversion as a comment")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        if not args.path.is_dir():
            parser.error(f"not a directory: {args.path}")
        if args.judge and (args.perms_docs is None or not args.perms_docs.is_dir()):
            parser.error("--judge needs --perms-docs <azure-docs permissions directory>")
        if args.plan is not None and not args.plan.is_file():
            parser.error(f"not a file: {args.plan}")
        plan = args.plan

        def parse(path: Path) -> Inventory:
            return parse_dir(path) if plan is None else parse_with_plan(path, plan)

        try:
            inv = parse(args.path)
        except ValueError as e:
            parser.error(str(e))
        graph = build_graph(inv)
        findings, warnings = ([], []) if args.skip_scanners else run_scanners(args.path)
        parser_warnings = [u for u in inv.unresolved if u.startswith(("parser: ", "plan: "))]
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
            "scoped_detections": scoped_detections(chains, inv),
            "escalation_links": [p.model_dump(mode="json") for p in links],
            "findings": [f.model_dump(mode="json") for f in prioritize(findings, chains)],
            "unattached_findings": len(unattached),
            "warnings": warnings,
            "stride": [t.model_dump(mode="json") for t in stride(chains)],
            "remediations": [
                f.model_dump(mode="json") for f in remediate(args.path, inv, graph, chains, parse)
            ],
        }
        if args.agent:  # off by default: minutes on CPU, needs a local Ollama
            tb = Toolbox(args.path, inv, graph, findings)
            chat = cached(ollama_chat(args.model), args.cache_dir, args.model)
            out["agent"] = run_agent(tb, chat, args.model, args.max_turns).model_dump(mode="json")
        if args.judge:  # protocol of the gap benchmark (S9c): 5 answers, kept on 3 votes
            tb = Toolbox(args.path, inv, graph, findings, operation_docs(args.perms_docs))
            opts = {"temperature": 0.7, **({"num_predict": 4096} if args.reason else {})}
            chat = ollama_chat(args.model, options=opts)
            data_ops = data_operations(args.perms_docs)
            hits = []
            for p, i, op in judge_candidates(tb, chat, 5, 3, reason=args.reason):
                hit: dict[str, str | None] = {"principal": p, "identity": i, "operation": op}
                if op.lower() in data_ops:  # an AzureActivity rule would never fire
                    hit["sigma"] = hit["kql"] = None
                    hit["note"] = "DataAction: not in AzureActivity, needs resource logs"
                else:
                    hit["sigma"], hit["kql"] = hypothesis_rule(p, i, op)
                hits.append(hit)
            out["judge"] = {
                "model": args.model,
                "status": "unverified hypotheses, never in SARIF",
                "hits": hits,
            }
        print(json.dumps(out, indent=2))
        return 0
    if args.command == "report":
        try:
            scan = json.loads(args.scan.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            parser.error(f"cannot read scan JSON {args.scan}: {e}")
        if args.format == "md":
            print(to_markdown(scan), end="")
        elif args.format == "sarif":
            if args.source is None or not args.source.is_dir():
                parser.error("--format sarif needs --source <scanned directory>")
            print(json.dumps(to_sarif(scan, args.source), indent=2))
        else:
            print(json.dumps(scan, indent=2))
        return 0
    if args.command == "sigma":
        ids = args.rule or sorted(SPECS, key=lambda r: int(r[1:]))
        if unknown := [r for r in ids if r not in SPECS]:
            parser.error(f"unknown rule(s): {', '.join(unknown)}")
        docs = []
        for rule_id in ids:
            text = template(rule_id)
            if args.kql:
                kql = verify(text, rule_id).kql or "conversion failed"
                text += "".join(f"# {line}\n" for line in kql.splitlines())
            docs.append(text)
        print("---\n".join(docs), end="")
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
