# Gap: the role comes from a variable default, and the block uses count.
data "azurerm_subscription" "current" {}

variable "grant_admin" {
  type    = bool
  default = true
}

variable "admin_role" {
  type    = string
  default = "Owner"
}

resource "azurerm_user_assigned_identity" "ci" {
  name                = "id-ci"
  resource_group_name = "rg-gap"
  location            = "westeurope"
}

resource "azurerm_role_assignment" "ci" {
  count                = var.grant_admin ? 1 : 0
  scope                = data.azurerm_subscription.current.id
  role_definition_name = var.admin_role
  principal_id         = azurerm_user_assigned_identity.ci.principal_id
}
