"""What each escalation rule leaves in Azure Monitor logs when it is used: table, field, values.

Every value is sourced (pages read 2026-11-30). Control-plane operations land in AzureActivity
under the action name; Entra changes land in AuditLogs under an activity name; Key Vault secret
reads land in AzureDiagnostics only once a diagnostic setting routes them there.
"""

from dataclasses import dataclass

from cloudthreat.graph.build import CAPABILITIES

MS = "https://learn.microsoft.com"
ACTIVITY = f"{MS}/azure/azure-monitor/reference/tables/azureactivity"
ACTIVITY_SCHEMA = f"{MS}/azure/azure-monitor/essentials/activity-log-schema"
ENTRA_AUDIT = f"{MS}/entra/identity/monitoring-health/reference-audit-activities"
ELEVATE = f"{MS}/azure/role-based-access-control/elevate-access-global-admin"
KEY_VAULT = f"{MS}/azure/key-vault/general/logging"
DIRECTORY_AUDIT = f"{MS}/graph/api/resources/directoryaudit"  # result: operationResult
# Microsoft Sentinel Entra ID rules filter Result =~ "success" on the same activities
SENTINEL_ENTRA = "https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/FirstAppOrServicePrincipalCredential.yaml"
KEY_VAULT_MONITOR = f"{MS}/azure/key-vault/general/monitor-key-vault"

# Sigma logsource service -> Log Analytics table (conversion target of pySigma)
TABLES = {"activitylogs": "AzureActivity", "auditlogs": "AuditLogs", "keyvault": "AzureDiagnostics"}
OPERATION_FIELD = {
    "AzureActivity": "OperationNameValue",
    "AuditLogs": "OperationName",
    "AzureDiagnostics": "OperationName",
}


@dataclass(frozen=True)
class LogSpec:
    service: str  # Sigma logsource service, key of TABLES
    operations: tuple[str, ...]  # values of OPERATION_FIELD[table]; any one matches
    sources: tuple[str, ...]
    extra: tuple[tuple[str, str], ...] = ()  # more field == value conditions
    note: str = ""  # what must be true for the log to exist

    @property
    def table(self) -> str:
        return TABLES[self.service]


def _actions(kind: str) -> tuple[str, ...]:
    """Control-plane actions that grant CAN_EXECUTE_CODE on a resource kind (build.py)."""
    return tuple(
        a
        for edge, k, acts in CAPABILITIES
        if edge == "CAN_EXECUTE_CODE" and k == kind
        for a in acts
    )


_SUCCEEDED = (
    ("ActivityStatusValue", "Succeeded"),
)  # values: Started, Succeeded, Failed (ACTIVITY)
# values: success, failure, timeout, unknownFutureValue (DIRECTORY_AUDIT)
_AUDIT_OK = (("Result", "success"),)


def _audit(ops: tuple[str, ...], *sources: str, note: str = "") -> LogSpec:
    """An Entra audit activity that succeeded."""
    return LogSpec("auditlogs", ops, (*sources, DIRECTORY_AUDIT, SENTINEL_ENTRA), _AUDIT_OK, note)


_SECRET = (
    "Update application - Certificates and secrets management",
    "Add service principal credentials",
)
_ROLE_MEMBER = ("Add member to role", "Add eligible member to role")
_SECRET_GET = LogSpec(
    "keyvault",
    ("SecretGet",),
    (KEY_VAULT, KEY_VAULT_MONITOR),
    (("ResourceProvider", "MICROSOFT.KEYVAULT"),),
    "Key Vault diagnostic setting routing AuditEvent logs to Log Analytics (AzureDiagnostics)",
)

SPECS: dict[str, LogSpec] = {
    "R10": LogSpec(
        "activitylogs",
        ("Microsoft.Authorization/roleAssignments/write",),
        (ACTIVITY, ACTIVITY_SCHEMA),
        _SUCCEEDED,
    ),
    "R11": _audit(_SECRET, ENTRA_AUDIT),
    "R12": _audit(_ROLE_MEMBER, ENTRA_AUDIT),
    "R13": _audit(
        ("User has elevated their access to User Access Administrator for their Azure Resources",),
        ELEVATE,
        note="Entra audit entry for elevate access is in preview (Azure RBAC (Elevated Access))",
    ),
    "R14": _audit(_ROLE_MEMBER, ENTRA_AUDIT),
    "R15": _audit(("Add app role assignment to service principal",), ENTRA_AUDIT),
    "R16": _audit(_SECRET, ENTRA_AUDIT),
    "R17": _audit(_SECRET, ENTRA_AUDIT),
    "R18": LogSpec("activitylogs", _actions("vm"), (ACTIVITY,), _SUCCEEDED),
    "R19": LogSpec("activitylogs", _actions("app"), (ACTIVITY,), _SUCCEEDED),
    "R20": _SECRET_GET,
    # shortcut: blob reads (StorageBlobLogs) left out: the GetBlob operation name is not sourced yet
    "R21": LogSpec(
        "activitylogs",
        (
            "Microsoft.Storage/storageAccounts/listkeys/action",
            "Microsoft.Storage/storageAccounts/listAccountSas/action",
        ),
        (ACTIVITY,),
        _SUCCEEDED,
    ),
    "R22": _SECRET_GET,
    "R23": LogSpec("activitylogs", _actions("automation"), (ACTIVITY,), _SUCCEEDED),
    "R24": LogSpec("activitylogs", _actions("logic_app"), (ACTIVITY,), _SUCCEEDED),
    "R25": LogSpec("activitylogs", _actions("vmss"), (ACTIVITY,), _SUCCEEDED),
    "R26": LogSpec("activitylogs", _actions("container_group"), (ACTIVITY,), _SUCCEEDED),
    "R27": LogSpec("activitylogs", _actions("aks"), (ACTIVITY,), _SUCCEEDED),
    # an owner adding a member; membership granted in Terraform is not an attack event
    "R29": LogSpec("activitylogs", _actions("apim"), (ACTIVITY,), _SUCCEEDED),
    "R28": _audit(("Add member to group",), ENTRA_AUDIT),
}
