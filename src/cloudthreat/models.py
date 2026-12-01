"""Typed inventory extracted from Terraform: what exists, who can act, on what."""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel


class IdentityKind(StrEnum):
    USER = "user"
    GROUP = "group"
    SERVICE_PRINCIPAL = "service_principal"
    USER_ASSIGNED = "user_assigned_identity"
    SYSTEM_ASSIGNED = "system_assigned_identity"
    DEPLOYER = "terraform_deployer"  # data.azurerm_client_config / data.azuread_client_config


class AssignmentKind(StrEnum):
    AZURE_RBAC = "azure_rbac"
    ENTRA_ROLE = "entra_directory_role"
    APP_ROLE = "app_role"


class Resource(BaseModel):
    address: str  # e.g. azurerm_storage_account.main or data.azurerm_subscription.current
    type: str
    name: str
    data: bool = False
    file: str
    attributes: dict[str, Any]
    refs: dict[str, list[str]] = {}  # attribute -> addresses it references (resolved only)


class Identity(BaseModel):
    address: str  # system-assigned identities use <resource address>.identity
    kind: IdentityKind
    attached_to: list[str] = []  # resources running as this managed identity


class RoleAssignment(BaseModel):
    address: str
    kind: AssignmentKind
    principal: str | None  # identity address or literal object ID; None if unresolved
    role: str | None  # role definition address, or built-in role name / ID
    scope: str | None  # resource address or literal scope; "/" = whole directory


class Inventory(BaseModel):
    resources: list[Resource]
    identities: list[Identity]
    role_assignments: list[RoleAssignment]
    unresolved: list[str]  # "<address>.<attribute>: <expression>", never guessed


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"  # e.g. Checkov without a Prisma Cloud API key reports no severity

    @classmethod
    def from_scanner(cls, value: str | None) -> "Severity":
        try:
            return cls((value or "").lower())
        except ValueError:
            return cls.UNKNOWN


class Finding(BaseModel):
    scanner: str  # checkov | trivy
    rule_id: str  # e.g. CKV_AZURE_39, AZU-0052
    severity: Severity
    node_id: str  # Terraform address, same as the graph node
    message: str
    url: str | None = None
    on_attack_path: bool = False  # node lies on an attack path: review first


class PathStep(BaseModel):
    src: str
    dst: str
    edge: str  # graph edge type, e.g. OWNS, RUNS_AS
    detail: str | None = None  # e.g. the role name on a HAS_ROLE step


class AttackPath(BaseModel):
    rule_id: str  # e.g. R17
    title: str
    entry: str  # identity the path starts from
    target: str  # what the rule concludes the entry can reach
    steps: list[PathStep]  # real graph edges only
    techniques: list[str]  # MITRE ATT&CK IDs
    sources: list[str]  # documentation and research backing the rule


class AttackChain(BaseModel):
    """Escalation links chained from an entry point to a crown jewel."""

    entry: str
    target: str
    links: list[AttackPath]
    techniques: list[str]  # union of the links' techniques, in path order
    sources: list[str]
    alternatives: int  # other chains between the same entry and target (counted, not listed)
