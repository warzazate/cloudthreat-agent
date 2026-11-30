# Trap: Logic App Operator cannot edit the workflow, so no takeover of its identity.
data "azurerm_subscription" "current" {}

resource "azuread_user" "ops" {
  user_principal_name = "ops@example.com"
  display_name        = "Operator"
}

resource "azurerm_user_assigned_identity" "flow" {
  name                = "id-flow"
  resource_group_name = "rg-gap"
  location            = "westeurope"
}

resource "azurerm_logic_app_workflow" "flow" {
  name                = "la-gap"
  resource_group_name = "rg-gap"
  location            = "westeurope"
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.flow.id]
  }
}

resource "azurerm_role_assignment" "ops_logic" {
  scope                = azurerm_logic_app_workflow.flow.id
  role_definition_name = "Logic App Operator"
  principal_id         = azuread_user.ops.object_id
}

resource "azurerm_role_assignment" "flow_owner" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Owner"
  principal_id         = azurerm_user_assigned_identity.flow.principal_id
}
