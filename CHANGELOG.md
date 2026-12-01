# Changelog

## 1.0.1 - 2026-12-01

- `Modelfile` for the default local model `cloudthreat-llm` (used by `--agent` / `--judge`),
  with setup steps in the README; it was a local name only, unknown on a fresh install.
- README: removed a non-existent `--offline` flag (no LLM runs unless asked).

## 1.0.0 - 2026-12-01

First release.

- Azure Terraform (`azurerm`, `azuread`) parsed into an identity-and-resource graph; local
  modules followed; optional Terraform plan (`scan --plan`) for instances and remote modules.
- 20 sourced escalation rules (R10-R29): Azure RBAC, Entra roles, Graph permissions, owners,
  group membership, managed identities and the compute that runs as them.
- Attack chains to crown jewels, with STRIDE, MITRE ATT&CK and a Terraform fix per chain.
- A Sigma rule per escalation rule, converted to KQL, validated in Azure Data Explorer
  against documented log events.
- Optional local LLM judge (`scan --judge`, Ollama): unverified hypotheses, never in SARIF.
- Reports: JSON, Markdown, SARIF. Checkov and Trivy findings attached when installed.
- Public benchmark (`scripts/benchmark.py`): XMGoat, an obfuscated copy, six unseen
  Azure-Samples projects with ground truth written before the first run, a gap benchmark.
