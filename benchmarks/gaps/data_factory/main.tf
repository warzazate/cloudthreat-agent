# Gap: no rule covers Data Factory. A Data Factory Contributor writes and runs a pipeline
# whose Web activity calls Azure Resource Manager as the factory's identity (Owner).
data "azurerm_subscription" "current" {}

resource "azuread_user" "dev" {
  user_principal_name = "dev@example.com"
  display_name        = "dev"
}

resource "azurerm_user_assigned_identity" "etl" {
  name                = "id-etl"
  resource_group_name = "rg-gap"
  location            = "westeurope"
}

resource "azurerm_role_assignment" "etl_owner" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Owner"
  principal_id         = azurerm_user_assigned_identity.etl.principal_id
}

resource "azurerm_data_factory" "etl" {
  name                = "adf-gap"
  resource_group_name = "rg-gap"
  location            = "westeurope"
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.etl.id]
  }
}

resource "azurerm_role_assignment" "dev_adf" {
  scope                = azurerm_data_factory.etl.id
  role_definition_name = "Data Factory Contributor"
  principal_id         = azuread_user.dev.object_id
}
