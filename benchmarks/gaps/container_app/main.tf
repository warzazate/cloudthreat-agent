# Gap: no rule covers Container Apps. A Contributor on the app opens its console and asks
# the local identity endpoint for a token of its managed identity, which is Owner.
data "azurerm_subscription" "current" {}

resource "azuread_user" "dev" {
  user_principal_name = "dev@example.com"
  display_name        = "dev"
}

resource "azurerm_user_assigned_identity" "api" {
  name                = "id-api"
  resource_group_name = "rg-gap"
  location            = "westeurope"
}

resource "azurerm_role_assignment" "api_owner" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Owner"
  principal_id         = azurerm_user_assigned_identity.api.principal_id
}

resource "azurerm_container_app" "api" {
  name                         = "ca-gap"
  resource_group_name          = "rg-gap"
  container_app_environment_id = "/subscriptions/x/resourceGroups/rg-gap/providers/Microsoft.App/managedEnvironments/env"
  revision_mode                = "Single"
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.api.id]
  }
  template {
    container {
      name   = "api"
      image  = "mcr.microsoft.com/k8se/quickstart:latest"
      cpu    = 0.25
      memory = "0.5Gi"
    }
  }
}

resource "azurerm_role_assignment" "dev_app" {
  scope                = azurerm_container_app.api.id
  role_definition_name = "Contributor"
  principal_id         = azuread_user.dev.object_id
}
