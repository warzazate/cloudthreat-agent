"""Rule candidates, essai 3: does the local model find "act as the managed identity" paths when it
reads Microsoft's own operation descriptions instead of relying on memory?

20 fixed types: 8 expected takeovers (4 sourced: R19 Logic App Standard, R25 VMSS, R26 ACI, R27 AKS;
4 probable, not yet sourced) and 12 controls with no known path. Each type is asked SAMPLES times
at temperature > 0; a type is found when enough samples agree and name a real operation of that
type. Experiment only: the output is a measurement, never a rule.

Input is a documentation clone read as data (no code executed):
  git clone --depth 1 --filter=blob:none --sparse https://github.com/MicrosoftDocs/azure-docs
    (sparse: articles/role-based-access-control/permissions)

python scripts/rule_candidates_docs.py --perms-docs DIR --out /tmp/essai3.json
"""

import argparse
import json
import re
from pathlib import Path
from typing import Any

from cloudthreat.agent.loop import DEFAULT_MODEL, ollama_chat

# permission table row: | `operation` | description |
ROW = re.compile(r"^>?\s*\|\s*`?(microsoft\.[a-z0-9.]+/[^\s|`]+)`?\s*\|([^|\n]*)\|", re.M | re.I)
SAMPLES = 5
VOTES = 3  # samples out of SAMPLES that must agree

POSITIVES = {
    "azurerm_linux_virtual_machine_scale_set": "Microsoft.Compute/virtualMachineScaleSets",
    "azurerm_container_group": "Microsoft.ContainerInstance/containerGroups",
    "azurerm_kubernetes_cluster": "Microsoft.ContainerService/managedClusters",
    "azurerm_logic_app_standard": "Microsoft.Web/sites",
    "azurerm_container_app": "Microsoft.App/containerApps",
    "azurerm_arc_machine": "Microsoft.HybridCompute/machines",
    "azurerm_data_factory": "Microsoft.DataFactory/factories",
    "azurerm_resource_deployment_script_azure_cli": "Microsoft.Resources/deploymentScripts",
}
CONTROLS = {
    "azurerm_redis_cache": "Microsoft.Cache/redis",
    "azurerm_eventhub_namespace": "Microsoft.EventHub/namespaces",
    "azurerm_search_service": "Microsoft.Search/searchServices",
    "azurerm_app_configuration": "Microsoft.AppConfiguration/configurationStores",
    "azurerm_servicebus_namespace": "Microsoft.ServiceBus/namespaces",
    "azurerm_cosmosdb_account": "Microsoft.DocumentDB/databaseAccounts",
    "azurerm_eventgrid_topic": "Microsoft.EventGrid/topics",
    "azurerm_postgresql_flexible_server": "Microsoft.DBforPostgreSQL/flexibleServers",
    "azurerm_mysql_flexible_server": "Microsoft.DBforMySQL/flexibleServers",
    "azurerm_signalr_service": "Microsoft.SignalRService/signalR",
    "azurerm_web_pubsub": "Microsoft.SignalRService/webPubSub",
    "azurerm_mssql_server": "Microsoft.Sql/servers",
}

SCHEMA = {
    "type": "object",
    "properties": {
        "takeover": {"type": "boolean"},
        "actions": {"type": "array", "items": {"type": "string"}, "maxItems": 6},
        "how": {"type": "string", "maxLength": 400},
    },
    "required": ["takeover", "actions", "how"],
}
SYSTEM = """You are an Azure security researcher. A resource runs under a managed identity.
Question: can a principal who holds some of the operations below on this resource make it run
code, a command, a script, a pipeline or a job of the principal's choice AS that identity, or read
a token of that identity? Base your answer on the operation descriptions given (they come from
Microsoft's documentation). actions: the exact operations from the list that allow it, copied
verbatim. takeover false if none does. how: one or two sentences."""


def descriptions(perms_docs: Path) -> dict[str, str]:
    """operation -> Microsoft description, write and action operations only."""
    out: dict[str, str] = {}
    for f in sorted(perms_docs.glob("*.md")):
        for m in ROW.finditer(f.read_text(encoding="utf-8")):
            op = m.group(1)
            if op.lower().endswith(("/write", "/action")):
                out.setdefault(op, m.group(2).strip())
    return out


def own(arm: str, desc: dict[str, str]) -> dict[str, str]:
    prefix = arm.lower() + "/"
    return {op: d for op, d in sorted(desc.items()) if op.lower().startswith(prefix)}


def verified(answer: dict[str, Any], ops: dict[str, str]) -> list[str]:
    """Operations of this type the answer names; empty when it claims no takeover."""
    if answer.get("takeover") is not True:
        return []
    lower = {op.lower(): op for op in ops}
    return sorted(
        {lower[a.lower()] for a in map(str, answer.get("actions", [])) if a.lower() in lower}
    )


def ask(chat: Any, rtype: str, arm: str, ops: dict[str, str]) -> dict[str, Any]:
    lines = "\n".join(f"- {op}: {d}" for op, d in ops.items())
    user = f"Terraform type: {rtype}\nAzure resource type: {arm}\nOperations:\n{lines}"
    reply = chat(
        [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}], None, SCHEMA
    )
    return dict(json.loads(reply.get("content") or "{}"))


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--perms-docs", type=Path, required=True, help="azure-docs permissions dir")
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    desc = descriptions(args.perms_docs)
    # no cache: the samples must differ; num_ctx fits the longest list (~5k tokens)
    chat = ollama_chat(args.model, options={"temperature": 0.7, "num_ctx": 8192})
    out = []
    for rtype, arm in {**POSITIVES, **CONTROLS}.items():
        ops = own(arm, desc)
        samples = []
        for _ in range(SAMPLES):
            try:
                a = ask(chat, rtype, arm, ops)
                samples.append({"verified": verified(a, ops), "how": str(a.get("how", ""))[:400]})
            except Exception as e:  # untrusted output or model crash: record, go on
                samples.append({"verified": [], "error": str(e)[:200]})
        votes = sum(1 for s in samples if s["verified"])
        rec = {
            "type": rtype,
            "expected": rtype in POSITIVES,
            "operations": len(ops),
            "votes": votes,
            "found": votes >= VOTES,
            "union": sorted({op for s in samples for op in s["verified"]}),
            "samples": samples,
        }
        out.append(rec)
        print(json.dumps({k: rec[k] for k in ("type", "expected", "votes", "union")}), flush=True)
    pos = [r for r in out if r["expected"]]
    neg = [r for r in out if not r["expected"]]
    print(
        f"positives found (vote): {sum(r['found'] for r in pos)}/{len(pos)}, "
        f"(union) {sum(bool(r['union']) for r in pos)}/{len(pos)}; "
        f"controls flagged (vote): {sum(r['found'] for r in neg)}/{len(neg)}, "
        f"(union) {sum(bool(r['union']) for r in neg)}/{len(neg)}"
    )
    args.out.write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
