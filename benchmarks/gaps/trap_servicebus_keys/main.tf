# Trap: Contributor on a Service Bus namespace lists access keys (data access); the
# namespace identity only reads customer-managed keys, no code runs as it.
data "azurerm_subscription" "current" {}

resource "azuread_user" "dev" {
  user_principal_name = "dev@example.com"
  display_name        = "dev"
}

resource "azurerm_user_assigned_identity" "bus" {
  name                = "id-bus"
  resource_group_name = "rg-gap"
  location            = "westeurope"
}

resource "azurerm_role_assignment" "bus_owner" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Owner"
  principal_id         = azurerm_user_assigned_identity.bus.principal_id
}

resource "azurerm_servicebus_namespace" "bus" {
  name                = "sb-gap"
  resource_group_name = "rg-gap"
  location            = "westeurope"
  sku                 = "Premium"
  capacity            = 1
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.bus.id]
  }
}

resource "azurerm_role_assignment" "dev_bus" {
  scope                = azurerm_servicebus_namespace.bus.id
  role_definition_name = "Contributor"
  principal_id         = azuread_user.dev.object_id
}
