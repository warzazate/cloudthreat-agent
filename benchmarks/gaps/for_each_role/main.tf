# Gap: the Owner role is only known through for_each over a local map.
data "azurerm_subscription" "current" {}

resource "azurerm_user_assigned_identity" "app" {
  name                = "id-app"
  resource_group_name = "rg-gap"
  location            = "westeurope"
}

locals {
  app_roles = {
    admin = "Owner"
  }
}

resource "azurerm_role_assignment" "app" {
  for_each             = local.app_roles
  scope                = data.azurerm_subscription.current.id
  role_definition_name = each.value
  principal_id         = azurerm_user_assigned_identity.app.principal_id
}
