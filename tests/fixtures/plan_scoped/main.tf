# --plan after apply: the application and service principal exist, so the plan knows their IDs.
# Chain: dev owns app (R17) -> app service principal reads the Key Vault secrets (R20).
data "azurerm_client_config" "current" {}

resource "azuread_user" "dev" {
  user_principal_name = "dev@example.org"
  display_name        = "dev"
}

resource "azuread_application" "app" {
  display_name = "pipeline-app"
  owners       = [azuread_user.dev.object_id]
}

resource "azuread_service_principal" "app" {
  client_id = azuread_application.app.client_id
}

resource "azuread_application" "other" {
  display_name = "not-on-a-path"
}

resource "azurerm_key_vault" "kv" {
  name                = "kv-scoped"
  location            = "westeurope"
  resource_group_name = "rg-scoped"
  tenant_id           = data.azurerm_client_config.current.tenant_id
  sku_name            = "standard"
}

resource "azurerm_role_assignment" "kv" {
  scope                = azurerm_key_vault.kv.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azuread_service_principal.app.object_id
}
