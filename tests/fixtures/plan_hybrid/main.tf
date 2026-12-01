# --plan fixture: the role comes through a for expression the HCL parser does not evaluate,
# and a registry module (code not in the directory) creates a role assignment.
data "azurerm_subscription" "current" {}

variable "roles" {
  default = { ops = "Owner" }
}

resource "azurerm_user_assigned_identity" "app" {
  name                = "id-app"
  resource_group_name = "rg-plan"
  location            = "westeurope"
}

resource "azurerm_role_assignment" "app" {
  for_each             = { for k, v in var.roles : k => upper(v) == "OWNER" ? "Owner" : v }
  scope                = data.azurerm_subscription.current.id
  role_definition_name = each.value
  principal_id         = azurerm_user_assigned_identity.app.principal_id
}

module "rbac" {
  source = "example-org/rbac/azurerm"
  scope  = data.azurerm_subscription.current.id
}
