# Trap: Reader on the subscription cannot write runbooks, so the reader identity does not
# reach the Owner identity of the Automation Account.
data "azurerm_subscription" "current" {}

resource "azurerm_user_assigned_identity" "reader" {
  name                = "id-reader"
  resource_group_name = "rg-gap"
  location            = "westeurope"
}

resource "azurerm_role_assignment" "reader" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Reader"
  principal_id         = azurerm_user_assigned_identity.reader.principal_id
}

resource "azurerm_user_assigned_identity" "runbook" {
  name                = "id-runbook"
  resource_group_name = "rg-gap"
  location            = "westeurope"
}

resource "azurerm_automation_account" "aa" {
  name                = "aa-trap"
  resource_group_name = "rg-gap"
  location            = "westeurope"
  sku_name            = "Basic"
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.runbook.id]
  }
}

resource "azurerm_role_assignment" "runbook_owner" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Owner"
  principal_id         = azurerm_user_assigned_identity.runbook.principal_id
}
