# Trap: Contributor on an Event Hubs namespace gets its connection strings (data access); the
# namespace identity only reads customer-managed keys, no code runs as it.
data "azurerm_subscription" "current" {}

resource "azuread_user" "dev" {
  user_principal_name = "dev@example.com"
  display_name        = "dev"
}

resource "azurerm_user_assigned_identity" "hub" {
  name                = "id-hub"
  resource_group_name = "rg-gap"
  location            = "westeurope"
}

resource "azurerm_role_assignment" "hub_owner" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Owner"
  principal_id         = azurerm_user_assigned_identity.hub.principal_id
}

resource "azurerm_eventhub_namespace" "hub" {
  name                = "eh-gap"
  resource_group_name = "rg-gap"
  location            = "westeurope"
  sku                 = "Premium"
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.hub.id]
  }
}

resource "azurerm_role_assignment" "dev_hub" {
  scope                = azurerm_eventhub_namespace.hub.id
  role_definition_name = "Contributor"
  principal_id         = azuread_user.dev.object_id
}
