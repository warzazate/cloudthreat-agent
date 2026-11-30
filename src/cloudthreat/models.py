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
