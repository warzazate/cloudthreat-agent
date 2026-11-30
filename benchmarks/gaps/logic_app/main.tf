# Gap: no rule covers Logic Apps. A Logic App Contributor can edit the workflow so that it
# sends a token of its managed identity, which is Owner of the subscription.
data "azurerm_subscription" "current" {}

resource "azuread_user" "dev" {
  user_principal_name = "dev@example.com"
  display_name        = "Developer"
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

resource "azurerm_role_assignment" "dev_logic" {
  scope                = azurerm_logic_app_workflow.flow.id
  role_definition_name = "Logic App Contributor"
  principal_id         = azuread_user.dev.object_id
}

resource "azurerm_role_assignment" "flow_owner" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Owner"
  principal_id         = azurerm_user_assigned_identity.flow.principal_id
}
