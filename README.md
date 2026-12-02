# cloudthreat-agent

**Verified attack paths and validated detections from Azure Terraform, before deployment.**

`cloudthreat-agent` reads Azure Terraform, builds a deterministic identity-and-resource graph, and finds the attack paths an adversary could chain through Azure RBAC, Entra roles, Graph permissions, owners, groups and managed identities, up to a crown jewel (Key Vault, storage account, subscription, Global Administrator, Azure root). Each path comes with a STRIDE threat model, a Terraform fix verified by a re-scan, and a Sigma detection rule converted to KQL. An optional local LLM can look for what the rules miss; its output stays an unverified hypothesis.

> **Status: v1.0 (beta).** Deterministic paths, Sigma/KQL detections and a public benchmark. Read its limits below before trusting a result.

## Why

IaC scanners such as Checkov and Trivy flag misconfigurations one resource at a time. They do not show how an attacker would chain them, or how to detect that chain once deployed. `cloudthreat-agent` aims to close that gap, and to publish an honest benchmark of where it succeeds and where it fails.

## Design principles

- **The LLM never reads raw Terraform.** It queries a graph built deterministically.
- **No unverified path is reported.** A path is kept only if every edge exists in the graph.
- **Runs fully local.** No LLM by default; the optional one runs on [Ollama](https://ollama.com), on your machine.
- **Honest benchmark.** Results on public labs and on unseen projects, first blind runs and failures included.

## Roadmap

| Version | Milestone |
|---|---|
| v0.1 | Parse Azure Terraform into a graph, attach Checkov / Trivy findings |
| v0.2 | Deterministic privilege-escalation paths, tagged with MITRE ATT&CK |
| v0.3 | LLM agent with hypothesis-then-verification loop; Markdown, SARIF, JSON reports |
| v0.4 | Sigma rules converted to KQL, validated in Azure Data Explorer against documented log events (no live Azure subscription, so not replayed attacks) |
| v1.0 | Public benchmark on unseen projects, PyPI release |

## Install

```bash
pip install cloudthreat-agent        # Python 3.12+
```

## Usage

```bash
cloudthreat scan path/to/terraform > scan.json        # graph, attack paths, fixes, findings
cloudthreat report scan.json --format md              # or sarif (--source path/to/terraform)
cloudthreat sigma --kql                               # Sigma rule + KQL per escalation rule
```

`scan --plan plan.json` completes the static parse with a Terraform plan you provide: `terraform show -json` from your pipeline, or the output of `terraform test -json -verbose` with mocked providers (no Azure credential). The plan gives one resource per `count` / `for_each` instance, role assignment values Terraform resolved, and the resources of remote modules; references between resources still come from the code.

With a plan made after deployment, the application and service principal object IDs exist: `scoped_detections` then holds, for each "add a credential to an application" hop of a chain (R11, R16, R17), the Sigma/KQL rule restricted to the IDs on that path (`TargetResources contains ...`), so secret rotation by pipelines on other applications does not fire it. Before deployment it is empty and the generic rule applies.

Checkov and Trivy findings are attached to the graph when those tools are installed (`--skip-scanners` to skip them).

`scan --agent` (off by default) lets a local LLM explore the graph through tools; every path it proposes is re-checked edge by edge, and kept apart as a hypothesis.

`scan --judge --perms-docs DIR` (off by default) lets a local LLM judge identity takeovers the rules miss, among candidates the code enumerates, with a Sigma rule per hit. `DIR` is `articles/role-based-access-control/permissions` from [MicrosoftDocs/azure-docs](https://github.com/MicrosoftDocs/azure-docs) (names and descriptions of Azure operations). Its output is an unverified hypothesis, never written to SARIF.

### Local LLM (optional)

`--agent` and `--judge` use the Ollama model `cloudthreat-llm` unless `--model` names another.
Create it once from the [`Modelfile`](Modelfile) of this repository (downloads qwen3:4b-instruct,
about 2.5 GB):

```bash
ollama create cloudthreat-llm -f Modelfile
```

The Modelfile can be changed at any time to use another model: edit `FROM` (and the
parameters), run `ollama create` again. Or pass any pulled model directly:
`--model qwen3.5:9b`. The README numbers were measured with the Modelfile as shipped.

## Benchmark

Reproduce it (Python 3.12+, deterministic, no LLM, about one minute from a fresh clone):

```bash
git clone https://github.com/warzazate/cloudthreat-agent && cd cloudthreat-agent
git submodule update --init --depth 1 labs/xmgoat labs/unseen/*
python3.12 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/python scripts/benchmark.py
```

Results at commit time:

| Measure | Count | Rate |
|---|---|---|
| XMGoat, expected chains found | 6/6 | 100 % |
| XMGoat, other (entry, jewel) pairs found, not judged | 4 |  |
| XMGoat obfuscated, expected chains found | 6/6 | 100 % |
| Unseen projects, expected pairs found (recall) | 7/12 | 58 % |
| Unseen projects, found pairs expected (precision) | 7/7 | 100 % |
| Gap benchmark, paths found by the rules | 3/8 | 38 % |
| Gap benchmark, false hops | 0 |  |
| Hops of found chains with a Sigma / KQL rule | 42/42 | 100 % |

Read these numbers with their limits:

- **XMGoat is not a blind test.** Its ground truth was written during development and the
  rules were built against it. The obfuscated copy (neutral resource names) only shows that
  the rules do not rely on names.
- **Unseen projects: the honest scores are the first runs.** Six public Azure-Samples
  projects in two batches, ground truth committed before the tool ever ran on them
  (`ground_truth/unseen.yaml`). Batch 1 (3 small projects): 1/2 found, 1 false pair. Batch 2
  (3 larger projects): 3/10 found, 1 false pair. Each run exposed bugs, fixed right after;
  the table shows the score after the fixes, which is no longer a blind measure.
- **What the unseen projects still miss.** 2 pairs need a storage account inside a remote
  registry module (use `--plan`). 3 pairs start from a principal that the tool shows only in
  the middle of a longer chain (a group reached from its members, a service principal from
  its owner): entries are the principals nothing else reaches.
- **LLM judge on batch 2 (`scan --judge`, cloudthreat-llm, qwen3 4B):** 1 candidate in the
  3 projects (Search Service Contributor on a search service that runs as its own managed
  identity), 0 kept. The takeover is real: a data source and indexer can authenticate with
  the service identity. A false negative of the small model; the regex reference kept it,
  for the wrong operation (`debugSessions/execute`). Foundation-Sec-8B-Reasoning (Cisco,
  GPU) kept it too, for the same wrong operation, and dropped it with `--reason`. The real
  route is the admin key (`listAdminKeys`), which no model named.
- **XMGoat "other" pairs** include the deployer's own Key Vault access policies: true, but
  expected, since the deployer created the vault.
- **The gap benchmark is built to fail.** Its cases are identity takeovers no rule covers;
  38 % is the share the rules still reach, the rest is what an optional LLM judge
  (`scan --judge`) is meant to find. No false hop.
- **Detection: 100 % by construction.** Every escalation rule has a Sigma template; the KQL is
  validated on documented events only (see Limitations).

## Development

Requires Python 3.12+.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pre-commit install
pytest
```

## Limitations

Terraform does not describe the full runtime state of Entra ID (manual role assignments, group memberships, Conditional Access, PIM). Attack paths found from Terraform alone are therefore partial.

The 20 KQL detections pass on Azure Data Explorer (`scripts/adx_s10.py`), but the test is partly circular: the events and the rules come from the same Microsoft documentation. It shows that the queries run on the real column names and separate an attack from close normal activity; it does not show that a real tenant emits these values.

With `--plan`, resources of remote modules carry the values the plan resolved but no references (a mocked plan has no `configuration`), so a link that goes through a module input is not found.

The LLM is optional. On the identity-takeover gap benchmark (`scripts/measure_gaps.py`), no local model tested (qwen3.5:9b, Foundation-Sec-8B-Reasoning) beat a regex over the operations a role grants; the best tied it (3/5, no false positive). Its proposals stay unverified hypotheses and never reach the SARIF output. Sigma rules written by an LLM are only a research script (`scripts/measure_sigma.py`); the rules the tool ships are code templates.

## License

[Apache-2.0](LICENSE)
