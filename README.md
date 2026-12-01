# cloudthreat-agent

**Verified attack paths and validated detections from Azure Terraform, before deployment.**

`cloudthreat-agent` reads Azure Terraform, builds a deterministic identity-and-resource graph, and finds the attack paths an adversary could chain from misconfigurations. A local LLM agent explores the graph through tools, and every path it proposes is re-verified by deterministic code before it is reported. Each verified path comes with a STRIDE threat model, a Terraform fix, and a Sigma detection rule converted to KQL.

> **Status: proof of concept (v0.4).** Deterministic paths, Sigma/KQL detections and the benchmarks run; no release yet. See the roadmap below.

## Why

IaC scanners such as Checkov and Trivy flag misconfigurations one resource at a time. They do not show how an attacker would chain them, or how to detect that chain once deployed. `cloudthreat-agent` aims to close that gap, and to publish an honest benchmark of where it succeeds and where it fails.

## Design principles

- **The LLM never reads raw Terraform.** It queries a graph built deterministically.
- **No unverified path is reported.** A path is kept only if every edge exists in the graph.
- **Runs fully local.** Default LLM backend is [Ollama](https://ollama.com); an `--offline` mode uses no LLM at all.
- **Honest benchmark.** Results against public vulnerable-by-design labs, including variance and failures.

## Roadmap

| Version | Milestone |
|---|---|
| v0.1 | Parse Azure Terraform into a graph, attach Checkov / Trivy findings |
| v0.2 | Deterministic privilege-escalation paths, tagged with MITRE ATT&CK |
| v0.3 | LLM agent with hypothesis-then-verification loop; Markdown, SARIF, JSON reports |
| v0.4 | Sigma rules converted to KQL, validated in Azure Data Explorer against documented log events (no live Azure subscription, so not replayed attacks) |
| v1.0 | Public benchmark, PyPI release |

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

The 18 KQL detections pass on Azure Data Explorer (`scripts/adx_s10.py`), but the test is partly circular: the events and the rules come from the same Microsoft documentation. It shows that the queries run on the real column names and separate an attack from close normal activity; it does not show that a real tenant emits these values.

The LLM is optional. On the identity-takeover gap benchmark (`scripts/measure_gaps.py`), no local model tested (qwen3.5:9b, Foundation-Sec-8B-Reasoning) beat a regex over the operations a role grants; the best tied it (3/5, no false positive). Its proposals stay unverified hypotheses and never reach the SARIF output.

## License

[Apache-2.0](LICENSE)
